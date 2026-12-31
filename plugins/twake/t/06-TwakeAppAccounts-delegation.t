use strict;
use warnings;
use Test::More;
use IO::String;
use JSON qw(to_json);

BEGIN { require 't/test-lib.pm'; }

# A recording LDAP: the user has one account
{

    package t::Mesg;
    sub new     { my ( $class, @entries ) = @_; return bless [@entries], $class }
    sub code    { return 0 }
    sub error   { return '' }
    sub entries { return @{ $_[0] } }
    sub count   { return scalar @{ $_[0] } }

    package t::Entry;
    sub new       { my ( $class, %args ) = @_; return bless {%args}, $class }
    sub get_value { return $_[0]->{ $_[1] } }

    package t::Ldap;
    our @CHANGES;
    sub new      { return bless {}, shift }
    sub root_dse { return 1 }
    sub bind     { return t::Mesg->new }

    sub search {
        return t::Mesg->new( t::Entry->new(
                uid          => 'acc1',
                userPassword => '{SSHA}hash'
            )
        );
    }
    sub add    { push @CHANGES, "add $_[1]";    return t::Mesg->new }
    sub modify { push @CHANGES, "modify $_[1]"; return t::Mesg->new }
    sub delete { push @CHANGES, "delete $_[1]"; return t::Mesg->new }
}

my $client;

sub portal {
    my (%ini) = @_;
    $client = LLNG::Manager::Test->new( {
            ini => {
                logLevel           => 'error',
                domain             => 'example.com',
                portal             => 'http://auth.example.com/',
                authentication     => 'Demo',
                userDB             => 'Same',
                requireToken       => 0,
                customPlugins      => '::Plugins::TwakeAppAccounts',
                twakeAppLdapBranch => 'ou=accounts,dc=example,dc=com',
                portalUserAttr     => 'uid',
                %ini,
            }
        }
    );
    $client->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'}
      ->ldap( t::Ldap->new );
}

sub post_form {
    my ( $path, $query, @args ) = @_;
    return $client->_post(
        $path,
        IO::String->new($query),
        length => length($query),
        accept => 'text/html',
        @args,
    );
}

sub refresh {
    my ($id) = @_;
    return $client->_get(
        '/refresh',
        accept => 'text/html',
        cookie => "lemonldap=$id",
    );
}

sub change {
    my ( $path, $id, %content ) = @_;
    my $page = $client->_get(
        '/deviceaccounts',
        accept => 'text/html',
        cookie => "lemonldap=$id",
    );
    my ($token) = $page->[2]->[0] =~ /id="token" value="([^"]*)"/;
    my $body = to_json( { %content, token => $token } );
    @t::Ldap::CHANGES = ();
    return $client->_post(
        "/deviceaccounts/$path",
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        cookie => "lemonldap=$id",
    );
}

sub allowed {
    my ( $id, $what ) = @_;
    is( change( 'add', $id, name => 'x' )->[0], 200, "$what: add accepted" );
    is( change( 'del', $id, uid => 'acc1' )->[0], 200, "$what: del accepted" );
}

sub refused {
    my ( $id, $user, $what ) = @_;

    # The session is really the one of the target
    is( $client->p->getApacheSession( $id, kind => 'SSO' )->data->{_user},
        $user, "$what: session of $user" );
    for ( [ add => name => 'x' ], [ del => uid => 'acc1' ] ) {
        my ( $path, @content ) = @$_;
        my $res = change( $path, $id, @content );
        is( $res->[0], 403, "$what: $path refused" );
        like( $res->[2]->[0], qr/another user/, '... for this reason' );
        is_deeply( \@t::Ldap::CHANGES, [], '... and nothing is changed' );
    }
}

# LLNG 2.0.0 has none of these plugins. Only a missing file skips the tests.
sub need {
    my ($name) = @_;
    my $file = "Lemonldap/NG/Portal/Plugins/$name.pm";
    plan skip_all => "$name needs a later LLNG"
      unless grep { !ref and -e "$_/$file" } @INC;
}

subtest 'Impersonation' => sub {
    need('Impersonation');
    portal( impersonationRule => 1 );

    my $id =
      expectCookie( post_form( '/', 'user=rtyler&password=rtyler&spoofId=' ) );
    allowed( $id, 'no user impersonated' );
    refresh($id);
    allowed( $id, 'no user impersonated, after a refresh' );

    $id = expectCookie(
        post_form( '/', 'user=rtyler&password=rtyler&spoofId=dwho' ) );
    refused( $id, 'dwho', 'dwho impersonated' );

    # A refresh drops the real_* attributes
    refresh($id);
    refused( $id, 'dwho', 'dwho impersonated, after a refresh' );
    refresh($id);
    refused( $id, 'dwho', 'dwho impersonated, after two refreshs' );
};

subtest 'Impersonation with other settings' => sub {
    need('Impersonation');
    portal(
        impersonationRule             => 1,
        impersonationPrefix           => 'orig_',
        impersonationHiddenAttributes => '_2fDevices, _loginHistory, _user',
    );
    my $id = expectCookie(
        post_form( '/', 'user=rtyler&password=rtyler&spoofId=dwho' ) );
    refused( $id, 'dwho', 'dwho impersonated' );
};

# Nothing left to compare the real user with
subtest 'Impersonation with every identifier hidden' => sub {
    need('Impersonation');
    for my $ini (
        { impersonationHiddenAttributes => '_user uid mail' },
        { hiddenAttributes              => '_password _user uid mail' },
      )
    {
        portal( impersonationRule => 1, %$ini );
        my $id = expectCookie(
            post_form( '/', 'user=rtyler&password=rtyler&spoofId=dwho' ) );
        refused( $id, 'dwho', 'dwho impersonated' );
        refresh($id);
        refused( $id, 'dwho', 'dwho impersonated, after a refresh' );
    }
};

subtest 'Attribute with the prefix, without Impersonation' => sub {
    my %vars = ( uid => 'uid', cn => 'cn', mail => 'mail' );
    for ( qw(real_name real_cn real_mail) ) {
        for my $ini (
            { demoExportedVars => { %vars, $_ => 'cn' } },
            { demoExportedVars => {%vars}, exportedVars => { $_ => 'cn' } },
          )
        {
            portal(%$ini);
            my $id = expectCookie( post_form( '/', 'user=dwho&password=dwho' ) );
            ok( $client->p->getApacheSession( $id, kind => 'SSO' )->data->{$_},
                "the session has $_" );
            allowed( $id, "ordinary user with $_" );
        }
    }

    # The same attributes, given by another backend or by Impersonation
    my $plugin = $client->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'};
    my %session = ( _userDB => 'Demo', cn => 'Doctor', mail => 'dwho@x.org' );
    for (
        [ real_mail => { real_mail => 'rtyler@x.org' } ],
        [ real_cn   => { real_cn   => 'Rose' } ],
      )
    {
        my ( $name, $attr ) = @$_;
        local $plugin->conf->{exportedVars} = { $name => 'x' };
        local $plugin->conf->{impersonationRule} = 0;
        ok( !$plugin->isDelegated( { %session, %$attr } ),
            "$name of the local directory: ordinary user" );
        is( $plugin->isDelegated( { %session, %$attr, _userDB => 'Proxy' } ),
            $name, "$name of a remote portal: other user" );
        $plugin->conf->{exportedVars} = {};
        is( $plugin->isDelegated( { %session, %$attr } ),
            $name, "$name not exported: other user" );
        $plugin->conf->{exportedVars}      = { $name => 'x' };
        $plugin->conf->{impersonationRule} = 1;
        is( $plugin->isDelegated( { %session, %$attr } ),
            $name, "$name with Impersonation enabled: other user" );
    }
    my $attr = { %session, real_mail => 'x', real__user => 'rtyler' };
    local $plugin->conf->{exportedVars} = { real_mail => 'x' };
    is( $plugin->isDelegated($attr),
        'real__user', 'the other attributes are still compared' );
};

subtest 'ContextSwitching' => sub {
    need('ContextSwitching');
    for my $ini ( {}, { contextSwitchingPrefix => 'ctx' } ) {
        portal(
            contextSwitchingRule           => 1,
            contextSwitchingStopWithLogout => 0,
            %$ini,
        );
        my $real = expectCookie( post_form( '/', 'user=rtyler&password=rtyler' ) );
        allowed( $real, 'before the switch' );

        my $id = expectCookie(
            post_form(
                '/switchcontext', 'spoofId=dwho', cookie => "lemonldap=$real"
            )
        );
        isnt( $id, $real, 'the context is switched' );
        refused( $id, 'dwho', 'dwho switched' );
        refresh($id);
        refused( $id, 'dwho', 'dwho switched, after a refresh' );
        allowed( $real, 'the session of the operator' );
    }
};

clean_sessions();
done_testing();
