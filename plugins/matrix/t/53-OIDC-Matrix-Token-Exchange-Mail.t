use warnings;
use Test::More;
use strict;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use HTTP::Message::PSGI qw(req_to_psgi res_from_psgi);
use MIME::Base64;
use Net::DNS;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# Only the full address exists, so a success proves the mail lookup
require Lemonldap::NG::Portal::UserDB::Demo;
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'alice@m.org'} = {
    uid  => 'alice@m.org',
    cn   => 'Alice',
    mail => 'alice@m.org',
};

$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'alice@srv.org'} = {
    uid  => 'alice@srv.org',
    cn   => 'Alice Srv',
    mail => 'alice@srv.org',
};

$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'alice@int.org'} = {
    uid  => 'alice@int.org',
    cn   => 'Alice Int',
    mail => 'alice@int.org',
};

# evil.org must not reach bob through its own @bob:evil.org
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{bob} = {
    uid  => 'bob',
    cn   => 'Bob',
    mail => 'bob@m.org',
};

# A server-controlled localpart with LDAP-filter / userControl-breaking
# characters would resolve to this account before the fix (GHSA-7pf3)
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'evil*user@atk.org'} = {
    uid  => 'evil*user@atk.org',
    cn   => 'Injected',
    mail => 'evil*user@atk.org',
};

# Localpart logins used to exercise userControl on a localpart that IS valid
# per the Matrix grammar: "alice" passes a letters-only userControl, "al.ice"
# (a dot) passes the localpart grammar but must still be refused by userControl.
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{alice} = {
    uid => 'alice',
    cn  => 'Alice',
};
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'al.ice'} = {
    uid => 'al.ice',
    cn  => 'Al Ice',
};

# Each e<n>.org delegates to an internal target
my %delegation = (
    'm.org'    => 'host.m.org:678',
    'evil.org' => 'host.evil.org:678',
    'atk.org'  => 'host.atk.org:678',
    'uc.org'   => 'host.uc.org:678',
    'e1.org'   => '10.0.0.5:8080',
    'e2.org'   => 'internal.e2.org:443',
    'e3.org'   => 'cgnat.e3.org:443',
    'e5.org'   => '[::1]:8448',
    'int.org'  => 'host.int.org:8080',
);

# srv.org has no .well-known, only an SRV record
my %srv = ( '_matrix-fed._tcp.srv.org' => 'host.hoster.org' );
my %dns = (
    ( map { $_ => '198.51.100.3' } qw(srv.org host.hoster.org) ),
    ( map { $_ => '198.51.100.1' }
          qw(m.org host.m.org evil.org host.evil.org atk.org host.atk.org
          uc.org host.uc.org) ),
    ( map { $_ => '198.51.100.2' } qw(e1.org e2.org e3.org e5.org int.org) ),
    'internal.e2.org' => '10.0.0.5',
    'host.int.org'    => '10.0.0.5',
    'cgnat.e3.org'    => '100.64.1.1',
    'e4.org'          => '127.0.0.1',
);

my ( @contacted, $certName );
my $app = sub {
    my $req  = Plack::Request->new(@_);
    my $host = $req->env->{HTTP_HOST};
    push @contacted, $host;
    ( my $name = $host ) =~ s/:\d+$//;
    if ( $req->path_info eq '/_matrix/federation/v1/openid/userinfo' ) {
        my %subs = (
            'host.m.org'    => { 'access_token=alice' => '@alice:m.org' },
            'host.int.org'  => { 'access_token=alice' => '@alice:int.org' },
            'host.hoster.org' => { 'access_token=srv' => '@alice:srv.org' },
            'host.evil.org' => {
                'access_token=alice' => '@alice:m.org',
                'access_token=bob'   => '@bob:evil.org',
            },
            'host.atk.org' => {
                'access_token=inj' => '@evil*user:atk.org',
            },
            'host.uc.org' => {
                'access_token=ucok'  => '@alice:uc.org',
                'access_token=ucbad' => '@al.ice:uc.org',
            },
        );
        if ( my $sub = $subs{$name}->{ $req->query_string } ) {
            return [ 200, [], [ JSON::to_json( { sub => $sub } ) ] ];
        }
        return [ 403, [],
            ['{"errcode": "M_UNAUTHORIZED", "error": "Bad token"}'] ];
    }
    if ( my $target = $delegation{$name} ) {
        return [ 200, [], [ JSON::to_json( { 'm.server' => $target } ) ] ];
    }
    return [ 404, [], [] ];
};
LWP::Protocol::PSGI->register($app);

# LWPx::ParanoidAgent resolves and checks the host itself before connecting:
# keep that part, and answer from $app instead of opening a socket
{

    package MockResolver;
    our @ISA = ('Net::DNS::Resolver');
    sub new    { bless {}, shift }
    sub bgsend { $_[0]->{q} = $_[1]; 'MOCK' }

    sub bgread {
        my $name   = $_[0]->{q};
        my $packet = Net::DNS::Packet->new($name);
        $packet->push( answer => Net::DNS::RR->new("$name 60 A $dns{$name}") )
          if $dns{$name};
        return $packet;
    }

    sub query {
        my ( $self, $name, $type ) = @_;
        my $packet = Net::DNS::Packet->new($name);
        $packet->push( answer => Net::DNS::RR->new("$name 60 A $dns{$name}") )
          if $dns{$name} and ( $type // 'A' ) eq 'A';
        $packet->push( answer =>
              Net::DNS::RR->new("$name 60 SRV 0 0 8448 $srv{$name}") )
          if $srv{$name} and ( $type // 'A' ) eq 'SRV';
        return $packet;
    }

    package main;
    require LWPx::Protocol::https_paranoid;
    no warnings qw(redefine once);
    *LWPx::Protocol::https_paranoid::request = sub {
        my ( $self, $request ) = @_;
        $self->{ua}->_resolve( $request->uri->host, $request )
          or die "No suitable addresses found";
        $certName = { $self->_extra_sock_opts }->{SSL_verifycn_name};
        my $env = req_to_psgi($request);
        $env->{HTTP_HOST} = $request->uri->host_port;
        my $res = res_from_psgi( $app->($env) );
        $res->request($request);
        return $res;
    };
}

sub exchange {
    my ( $op, $client, %params ) = @_;
    my $query = buildForm( {
            grant_type => 'urn:ietf:params:oauth:grant-type:token-exchange',
            client_id  => $client,
            scope      => 'openid profile email',
            %params,
        }
    );
    return $op->_post(
        '/oauth2/token', IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
            HTTP_AUTHORIZATION => "Basic " . encode_base64("$client:$client"),
        }
    );
}

sub rp {
    my ( $id, %opts ) = @_;
    return {
        oidcRPMetaDataOptionsClientID       => $id,
        oidcRPMetaDataOptionsClientSecret   => $id,
        oidcRPMetaDataOptionsAllowOffline   => 1,
        oidcRPMetaDataOptionsIDTokenSignAlg => "HS512",
        oidcRPMetaDataOptionsBypassConsent  => 1,
        oidcRPMetaDataOptionsRedirectUris   => 'http://test/',
        oidcRPMetaDataOptionsTokenXAuthorizedMatrix => '*',
        %opts,
    };
}

my $op = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            lwpSslOpts                      => { SSL_verify_mode => 0 },
            customPlugins                   => '::Plugins::MatrixTokenExchange',
            issuerDBOpenIDConnectActivation => 1,
            oidcRPMetaDataExportedVars      => {
                mail      => { name => "cn" },
                listed    => { name => "cn" },
                localpart => { name => "cn" },
                allow     => { mail => { name => "cn" } },
                wildallow => { mail => { name => "cn" } },
            },
            oidcRPMetaDataOptions => {
                mail => rp(
                    'mailrp', oidcRPMetaDataOptionsTokenXMatrixUser => 'mail'
                ),
                listed => rp(
                    'listedrp',
                    oidcRPMetaDataOptionsTokenXMatrixUser       => 'mail',
                    oidcRPMetaDataOptionsTokenXAuthorizedMatrix =>
                      'm.org,int.org',
                ),
                allow => rp(
                    'allowrp',
                    oidcRPMetaDataOptionsTokenXMatrixUser       => 'mail',
                    oidcRPMetaDataOptionsTokenXAuthorizedMatrix => 'int.org',
                    oidcRPMetaDataOptionsTokenXMatrixInternalHosts =>
                      'host.int.org',
                ),
                wildallow => rp(
                    'wildallowrp',
                    oidcRPMetaDataOptionsTokenXMatrixUser       => 'mail',
                    oidcRPMetaDataOptionsTokenXAuthorizedMatrix => '*',
                    oidcRPMetaDataOptionsTokenXMatrixInternalHosts =>
                      'host.int.org',
                ),
                localpart => rp('localrp'),
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);
my $resolver = MockResolver->new;
my $plugin =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::MatrixTokenExchange'};
$plugin->paranoidUa->resolver($resolver);
$plugin->dnsResolver($resolver);
is( $plugin->paranoidUa->{ssl_opts}->{SSL_verify_mode}, 0,
    'lwpSslOpts is passed to the paranoid agent' );

foreach my $client (qw(mailrp listedrp)) {
    my $res = exchange(
        $op, $client,
        subject_token  => 'alice',
        subject_issuer => 'm.org',
    );
    ok( expectJSON($res)->{access_token},
        "$client: \@alice:m.org found as alice\@m.org" );
}

# The certificate asked to an SRV target is the one of the Matrix server
@contacted = ();
my $srvRes = exchange(
    $op, 'mailrp',
    subject_token  => 'srv',
    subject_issuer => 'srv.org',
);
ok( expectJSON($srvRes)->{access_token}, 'server found by its SRV record' );
is( $contacted[-1], 'host.hoster.org:8448', 'the SRV target was contacted' );
is( $certName, 'srv.org', 'the certificate must be the one of srv.org' );

# A server answering for another domain is refused, even with "*"
my $res = exchange(
    $op, 'mailrp',
    subject_token  => 'alice',
    subject_issuer => 'evil.org',
);
expectReject( $res, 400 );

# A server answering for its own user only reaches that user's address
$res = exchange(
    $op, 'mailrp',
    subject_token  => 'bob',
    subject_issuer => 'evil.org',
);
expectReject( $res, 400 );

# With "*", a port or an IP literal never makes the portal query that host
foreach my $issuer ( '10.0.0.5:8080', '[::1]', 'm.org:678', "m.org\n" ) {
    @contacted = ();
    $res       = exchange(
        $op, 'mailrp',
        subject_token  => 'alice',
        subject_issuer => $issuer,
    );
    expectReject( $res, 400 );
    ok( !@contacted, "$issuer not contacted" );
}

# Nor does a server delegating to, or resolving to, an internal address
foreach my $issuer (qw(e1.org e2.org e3.org e4.org e5.org)) {
    @contacted = ();
    $res       = exchange(
        $op, 'mailrp',
        subject_token  => 'alice',
        subject_issuer => $issuer,
    );
    expectReject( $res, 400 );
    ok( !( grep { !/^e\d\.org:443$/ } @contacted ),
        "$issuer: only its own .well-known contacted" )
      or explain \@contacted;
}

# A listed server is filtered too: its delegation to an internal target
# is refused unless the RP allowlists that target.
@contacted = ();
$res = exchange(
    $op, 'listedrp',
    subject_token  => 'alice',
    subject_issuer => 'int.org',
);
expectReject( $res, 400 );
ok( !( grep { !/^int\.org:443$/ } @contacted ),
    'listed server: internal delegation not contacted' )
  or explain \@contacted;

# The RP allowlist lets the same delegation through.
@contacted = ();
$res = exchange(
    $op, 'allowrp',
    subject_token  => 'alice',
    subject_issuer => 'int.org',
);
ok( expectJSON($res)->{access_token},
    'allowlisted internal target accepted' );
ok( ( grep { /^host\.int\.org:8080$/ } @contacted ),
    'allowlisted internal target contacted' )
  or explain \@contacted;

# The allowlist is ignored for a server accepted through "*": the caller
# chooses the server, so it must stay fully paranoid.
@contacted = ();
$res = exchange(
    $op, 'wildallowrp',
    subject_token  => 'alice',
    subject_issuer => 'int.org',
);
expectReject( $res, 400 );
ok( !( grep { !/^int\.org:443$/ } @contacted ),
    'wildcard + allowlist: internal delegation not contacted' )
  or explain \@contacted;

# "*" authorizes no server when users are looked up by localpart
$res = exchange(
    $op, 'localrp',
    subject_token  => 'alice',
    subject_issuer => 'm.org',
);
expectReject( $res, 400 );

# A Matrix server cannot smuggle LDAP-filter metacharacters through the
# localpart: the resolved login "evil*user@atk.org" would match a directory
# entry, but the localpart grammar refuses "evil*user" before any lookup
# (GHSA-7pf3).
$res = exchange(
    $op, 'mailrp',
    subject_token  => 'inj',
    subject_issuer => 'atk.org',
);
expectReject( $res, 400 );

# userControl is the second gate, for a localpart that IS valid per the Matrix
# grammar. With a letters-only userControl, "alice" is accepted but "al.ice"
# (a dot -- allowed by the localpart grammar) is refused by userControl. This
# exercises the userControl branch, which the "evil*user" case above does not
# reach (the grammar rejects it first).
my $op2 = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            userControl                     => '^[a-z]+$',
            lwpSslOpts                      => { SSL_verify_mode => 0 },
            customPlugins                   => '::Plugins::MatrixTokenExchange',
            issuerDBOpenIDConnectActivation => 1,
            oidcRPMetaDataExportedVars      => { ucrp => { name => "cn" } },
            oidcRPMetaDataOptions           => {
                ucrp => rp(
                    'ucrpid',
                    oidcRPMetaDataOptionsTokenXAuthorizedMatrix => 'uc.org',
                ),
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);
my $plugin2 = $op2->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::MatrixTokenExchange'};
$plugin2->paranoidUa->resolver($resolver);
$plugin2->dnsResolver($resolver);

$res = exchange(
    $op2, 'ucrpid',
    subject_token  => 'ucok',
    subject_issuer => 'uc.org',
);
ok( expectJSON($res)->{access_token},
    'localpart "alice" accepted by a letters-only userControl' );

$res = exchange(
    $op2, 'ucrpid',
    subject_token  => 'ucbad',
    subject_issuer => 'uc.org',
);
expectReject( $res, 400 );

clean_sessions();
done_testing();
