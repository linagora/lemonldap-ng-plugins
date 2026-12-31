use warnings;
use Test::More;
use strict;
use IO::String;

# The key set after a password change is the one of the user who signed in, and
# the password must be changed for this very user. Check the sessions where the
# user described by the session may be somebody else.

BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
    plan skip_all => 'DBD::SQLite required'
      unless eval { require DBI; require DBD::SQLite; 1 };
}

require 't/test-lib.pm';

use HTTP::Response;
use LWP::UserAgent;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

our @CALLS;
my $op;

my $userdb = tempdb();
my $dbh    = DBI->connect("dbi:SQLite:dbname=$userdb");
$dbh->do('CREATE TABLE users (login text, password text, uid text)');

sub portal {
    my (%ini) = @_;

    # Forget the previous portal: it would load the new configuration too
    no warnings 'once';
    @Lemonldap::NG::Handler::Main::_onReload = ();
    &Lemonldap::NG::Handler::Main::cfgNum( 0, 0 );
    $op = LLNG::Manager::Test->new( {
            ini => {
                logLevel                  => 'error',
                domain                    => 'op.com',
                portal                    => 'http://auth.op.com',
                authentication            => 'Demo',
                userDB                    => 'Same',
                passwordDB                => 'Demo',
                portalRequireOldPassword  => 0,
                hideOldPassword           => 0,
                dbiAuthChain              => "dbi:SQLite:dbname=$userdb",
                dbiAuthUser               => '',
                dbiAuthPassword           => '',
                dbiAuthTable              => 'users',
                dbiAuthLoginCol           => 'login',
                dbiAuthPasswordCol        => 'password',
                dbiAuthPasswordHash       => '',
                dbiExportedVars           => { uid => 'uid' },
                slaveUserHeader           => 'My-Test',
                slaveExportedVars         => {},
                customPlugins             => '::Plugins::KrbProvisioning',
                krbProvisioningActivation => 1,
                krbRealm                  => 'EXAMPLE.COM',
                krbAdminServer            => 'kdc.example.com',
                krbServicePrincipal       => 'lemonldap/admin@EXAMPLE.COM',
                krbKeytab                 => '/nonexistent/krb.keytab',
                %ini,
            }
        }
    );

    # Installed after init: loading the plugin compiles its subs
    no warnings 'redefine';
    *Lemonldap::NG::Portal::Plugins::KrbProvisioning::_setKerberosPassword =
      sub { push @CALLS, "$_[1] $_[2]"; return 1; };
}

sub post {
    my ( $body, $id, %args ) = @_;
    @CALLS = ();
    return $op->_post(
        delete $args{path} || '/',
        IO::String->new($body),
        length => length($body),
        accept => 'application/json',
        ( $id ? ( cookie => "lemonldap=$id" ) : () ),
        %args,
    );
}

sub signIn {
    my ( $name, $body, %args ) = @_;
    my $id = getCookies( post( $body, undef, %args ) )->{lemonldap};
    ok( $id, "$name: signed in" );
    count(1);
    return $id;
}

# Change the password in the password tab
sub change {
    my ($id) = @_;
    $op->p->HANDLER->data( {} );
    post( 'newpassword=new&confirmpassword=new', $id );
}

sub provisioned {
    my ( $name, @expected ) = @_;
    is_deeply( \@CALLS, \@expected,
        "$name: " . ( @expected ? 'provisioned' : 'nothing provisioned' ) );
    count(1);
}

# ===========================================================================
# 1. The principal name is recorded at login, with or without a password
# ===========================================================================
{
    my $n = 'Password login';
    portal();
    my $id = signIn( $n, 'user=dwho&password=dwho' );
    provisioned( $n, 'dwho@EXAMPLE.COM dwho' );
    is( getSession($id)->data->{_krbLogin}, 'dwho', "$n: name recorded" );
    count(1);
    change($id);
    provisioned( "$n, password tab", 'dwho@EXAMPLE.COM new' );

    # /refresh authenticates nobody and keeps the name
    $op->_get(
        '/refresh',
        cookie => "lemonldap=$id",
        accept => 'text/html'
    );
    change($id);
    provisioned( "$n, password tab after a refresh", 'dwho@EXAMPLE.COM new' );

    # Session opened before the name was recorded
    my $session = getSession($id);
    $session->update( { _krbLogin => undef } );
    change($id);
    provisioned("$n, session without the name");

    # Session where the name is not the one of the user
    $session->update( { _krbLogin => 'rtyler' } );
    change($id);
    provisioned("$n, session with another name");

    # Another user signs in with the cookie of the first one
    my $ott =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::Upgrade'}->ott;
    my $token = $ott->can('createToken') ? $ott->createToken : $ott->storeState;
    my $res   = post( "confirm=1&upgrading=$token&user=rtyler&password=rtyler",
        $id, path => '/renewsession' );
    provisioned( '/renewsession', 'rtyler@EXAMPLE.COM rtyler' );
    change( getCookies($res)->{lemonldap} );
    provisioned( '/renewsession, password tab', 'rtyler@EXAMPLE.COM new' );
}
{
    my $n = 'Login without a password';
    portal( authentication => 'Slave', userDB => 'Demo' );
    @CALLS = ();
    my $res = $op->_get(
        '/',
        accept => 'text/html',
        custom => { HTTP_MY_TEST => 'dwho' }
    );
    my $id = expectCookie($res);
    provisioned($n);
    change($id);
    provisioned( "$n, password tab", 'dwho@EXAMPLE.COM new' );
}
{
    my $n = 'Second factor';
    portal(
        ext2fActivation      => 1,
        ext2fCodeActivation  => 0,
        ext2FSendCommand     => 't/sendOTP.pl -uid $uid',
        ext2FValidateCommand => 't/vrfyOTP.pl -uid $uid -code $code',
    );
    my $res = post( 'user=dwho&password=dwho', undef, accept => 'text/html' );
    my ( undef, undef, $query ) =
      expectForm( $res, undef, '/ext2fcheck?skin=bootstrap', 'token', 'code' );
    $query =~ s/code=/code=123456/;
    $res = post( $query, undef, path => '/ext2fcheck', accept => 'text/html' );
    change( expectCookie($res) );
    provisioned( "$n, password tab", 'dwho@EXAMPLE.COM new' );
}

# A variable sent under this name by a remote server, or exported under this
# name, is dropped
{
    my $n = 'Name sent by the UserDB';
    portal();
    no warnings 'redefine';
    my $orig = \&Lemonldap::NG::Portal::UserDB::Demo::setSessionInfo;
    local *Lemonldap::NG::Portal::UserDB::Demo::setSessionInfo = sub {
        my $res = $orig->(@_);
        $_[1]->{sessionInfo}->{_krbLogin} = 'rtyler';
        return $res;
    };
    my $id = signIn( $n, 'user=dwho&password=dwho' );
    is( getSession($id)->data->{_krbLogin}, 'dwho', "$n: dropped" );
    local $op->p->conf->{krbPrincipalAttribute} = 'absent';
    $id = signIn( $n, 'user=dwho&password=dwho' );
    ok( !getSession($id)->data->{_krbLogin}, "$n: dropped without attribute" );
    count(2);
}

# ===========================================================================
# 2. DBI: the login now belongs to alice, /refresh finds her
# ===========================================================================
foreach my $trace (qw(uid _user)) {
    my $n = "Login given to another user, whatToTrace=$trace";
    $dbh->do('DELETE FROM users');
    $dbh->do("INSERT INTO users VALUES ('$_', '$_', '$_')") for qw(bob alice);
    portal(
        authentication => 'DBI',
        passwordDB     => 'DBI',
        whatToTrace    => $trace
    );
    my $id = signIn( $n, 'user=bob&password=bob' );
    provisioned( "$n, login", 'bob@EXAMPLE.COM bob' );
    $dbh->do("UPDATE users SET login='old' WHERE uid='bob'");
    $dbh->do("UPDATE users SET login='bob' WHERE uid='alice'");
    $op->_get(
        '/refresh',
        cookie => "lemonldap=$id",
        accept => 'text/html'
    );
    is( getSession($id)->data->{uid}, 'alice', "$n: uid replaced" );
    count(1);
    change($id);
    provisioned("$n, password tab");
}

# ===========================================================================
# 3. Session of another user
# ===========================================================================
foreach my $prefix ( 'real_', 'my_', '' ) {
    my $n = "Impersonation, prefix '$prefix'";
    portal(
        impersonationRule           => 1,
        impersonationMergeSSOgroups => 0,
        impersonationPrefix         => $prefix
    );
    my $id = signIn( $n, 'user=dwho&password=dwho&spoofId=rtyler' );
    provisioned( "$n, login", 'dwho@EXAMPLE.COM dwho' );
    is( getSession($id)->data->{uid}, 'rtyler', "$n: session of rtyler" );
    count(1);
    change($id);
    provisioned("$n, password tab");

    # Nobody is impersonated
    $id = signIn( $n, 'user=dwho&password=dwho' );
    change($id);
    provisioned( "$n, own session", 'dwho@EXAMPLE.COM new' );
}
{
    my $n = 'ContextSwitching';
    portal( contextSwitchingRule => 1 );
    my $id  = signIn( $n, 'user=dwho&password=dwho' );
    my $res = $op->_get(
        '/switchcontext',
        cookie => "lemonldap=$id",
        accept => 'text/html'
    );
    my ( undef, undef, $query ) =
      expectForm( $res, undef, '/switchcontext', 'spoofId' );
    $query =~ s/spoofId=[^&]*/spoofId=rtyler/;
    $res = post(
        $query, $id,
        path   => '/switchcontext',
        accept => 'text/html'
    );
    my $id2 = expectCookie($res);
    is( getSession($id2)->data->{uid}, 'rtyler', "$n: session of rtyler" );
    count(1);
    provisioned($n);
    change($id2);
    provisioned("$n, password tab");
    change($id);
    provisioned( "$n, real session", 'dwho@EXAMPLE.COM new' );
}

# ===========================================================================
# 4. Proxy: the remote portal may open the session of another user
# ===========================================================================
{
    # Remote portal: accepts dwho/dwho and honours spoofId
    my $uid;
    no warnings 'redefine';
    local *LWP::UserAgent::request = sub {
        my ( $self, $request ) = @_;
        my $res = HTTP::Response->new(200);
        $res->header( 'Content-Type' => 'application/json' );
        if ( $request->uri =~ m#/session/my# ) {
            $res->content(qq({"uid":"$uid"}));
        }
        else {
            ($uid) = $request->content =~ /spoofId=(\w+)/;
            $uid ||= 'dwho';
            $res->content('{"error":"0","result":1}');
            $res->header( 'Set-Cookie' => 'lemonldap=remote' );
        }
        return $res;
    };
    my $opt   = 'proxyAuthServiceImpersonation';
    my %proxy = (
        cookieName       => 'external',
        proxyAuthService => 'http://remote.example.com',
        proxyCookieName  => 'lemonldap',
        passwordDB       => 'Null',
    );
    my $credentials = 'user=dwho&password=dwho';
    my $module      = { for => 0, type => 'Proxy' };
    foreach my $case (
        [ 'Proxy',      { authentication => 'Proxy' } ],
        [ 'Proxy user', { authentication => 'Demo', userDB => 'Proxy' } ],
        [
            'Proxy in Choice',
            {
                authentication          => 'Choice',
                authChoiceParam         => 'test',
                authChoiceModules       => { 1 => 'Proxy;Proxy;Null' },
                krbProvisioningBackends => '1',
            },
            '&test=1'
        ],
        [
            'Proxy in Combination',
            {
                authentication          => 'Combination',
                combination             => '[Remote]',
                combModules             => { Remote => $module },
                krbProvisioningBackends => 'Remote',
            }
        ],
      )
    {
        my ( $n, $conf, $choice ) = @$case;
        $choice //= '';
        portal( %proxy, %$conf );
        post( $credentials . $choice );
        provisioned( "$n without impersonation", 'dwho@EXAMPLE.COM dwho' );
        portal( %proxy, %$conf, $opt => 1 );
        foreach my $spoof ( '', '&spoofId=rtyler' ) {
            my $res = post( $credentials . $choice . $spoof );
            my $id  = getCookies($res)->{external};
            ok( $id,                                 "$n: signed in" );
            ok( !getSession($id)->data->{_krbLogin}, "$n: nothing recorded" );
            count(2);
            provisioned("$n with impersonation $spoof");
        }
    }

    # The option may be set for one module only
    my %one = (
        %proxy,
        authentication          => 'Choice',
        authChoiceParam         => 'test',
        krbProvisioningBackends => '1',
    );
    portal( %one,
        authChoiceModules => { 1 => qq'Proxy;Proxy;Null;;;{"$opt":1}' } );
    post("$credentials&test=1&spoofId=rtyler");
    provisioned('Option set in a choice');
    portal(
        %proxy,
        authentication => 'Combination',
        combination    => '[Remote]',
        combModules    => { Remote => { %$module, over => { $opt => 1 } } },
        krbProvisioningBackends => 'Remote',
    );
    post("$credentials&spoofId=rtyler");
    provisioned('Option set in a module of Combination');

    # It does not prevent another module from provisioning
    portal(
        %proxy,
        $opt           => 1,
        authentication => 'Combination',
        combination    => '[Local] or [Remote]',
        combModules    =>
          { Remote => $module, Local => { for => 0, type => 'Demo' } },
        krbProvisioningBackends => 'Local',
    );
    post($credentials);
    provisioned( 'Option set, other module', 'dwho@EXAMPLE.COM dwho' );
}

# What will never be provisioned is announced at startup
{
    my $class = 'Lemonldap::NG::Portal::Plugins::KrbProvisioning';
    my @base  = map { $_ => 'x' }
      qw(krbRealm krbAdminServer krbServicePrincipal krbKeytab);
    my $logs = sub {
        my @lines;
        my $conf = { multiValuesSeparator => '; ', @base, @_ };
        no strict 'refs';
        no warnings 'redefine';
        foreach my $level (qw(debug info notice warn error)) {
            *{"T::Log::$level"} = sub { push @lines, "$level $_[1]" };
        }
        my $plugin = bless { conf => $conf, logger => bless( {}, 'T::Log' ) },
          $class;
        ok( $plugin->init, 'the plugin loads' );
        return join "\n", @lines;
    };
    my $opt   = 'proxyAuthServiceImpersonation';
    my $proxy = qr/warn KrbProvisioning: $opt is set/;
    my $multi = qr/notice KrbProvisioning: several backends/;
    my @proxy = ( authentication => 'Proxy', userDB => 'Same' );
    like( $logs->( @proxy, $opt => 1 ), $proxy, 'Proxy with impersonation' );
    unlike( $logs->(@proxy), $proxy, 'Proxy without it' );
    unlike( $logs->( authentication => 'LDAP', $opt => 1 ),
        $proxy, 'option without Proxy' );
    like(
        $logs->(
            authentication => 'Combination',
            combModules => { P => { type => 'Proxy', over => { $opt => 1 } } }
        ),
        $proxy,
        'Proxy in Combination'
    );
    like(
        $logs->(
            authentication    => 'Choice',
            authChoiceModules => { P => qq'Proxy;Proxy;Null;;;{"$opt":1}' }
        ),
        $proxy,
        'Proxy in Choice'
    );
    like( $logs->( authentication => 'LDAP', passwordDB => 'Choice' ),
        $multi, 'several password backends' );
    unlike( $logs->( authentication => 'LDAP', passwordDB => 'LDAP' ),
        $multi, 'a single one' );
}

clean_sessions();
done_testing();
