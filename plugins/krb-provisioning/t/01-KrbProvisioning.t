use warnings;
use Test::More;
use strict;
use IO::String;

# The plugin hard-requires Authen::Krb5::Admin (Debian: libauthen-krb5-admin-perl);
# init() refuses to load without it, so there is nothing to test then.
BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
}

require 't/test-lib.pm';

use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

my $plugin_class = 'Lemonldap::NG::Portal::Plugins::KrbProvisioning';

# Capture provisioning calls and emitted logs. The actual overrides are
# installed *after* the portal is initialized (see below): loading the plugin
# .pm recompiles its subs, so an override placed before init() would be
# clobbered.
our @CALLS;
our @LOGS;
our $FAIL = 0;

my ( $op, $res );

# The keytab is never read here (the kadmin backend is mocked); any path does.
ok(
    $op = LLNG::Manager::Test->new( {
            ini => {
                logLevel                => 'warn',
                logger                  => 't::TestStdLogger',
                domain                  => 'op.com',
                portal                  => 'http://auth.op.com',
                authentication          => 'Demo',
                userDB                  => 'Same',
                customPlugins           => '::Plugins::KrbProvisioning',
                krbProvisioningActivation => 1,
                krbRealm                => 'EXAMPLE.COM',
                krbAdminServer          => 'kdc.example.com',
                krbServicePrincipal     => 'lemonldap/admin@EXAMPLE.COM',
                krbKeytab               => '/nonexistent/krb.keytab',
            }
        }
    ),
    'Portal with KrbProvisioning initialized'
);

my $plugin = $op->p->loadedModules->{$plugin_class};
ok( $plugin, 'KrbProvisioning plugin is loaded' );
count(1);

# ---------------------------------------------------------------------------
# Install overrides now that the plugin and the test logger are loaded.
# Method dispatch is resolved at call time, so these affect every subsequent
# login handled by the in-process portal. A flag lets us simulate a kadmind
# failure to prove the hook stays non-blocking.
# ---------------------------------------------------------------------------
{
    no warnings 'redefine', 'once';
    *Lemonldap::NG::Portal::Plugins::KrbProvisioning::_setKerberosPassword =
      sub {
        my ( $self, $princ, $pwd ) = @_;
        push @CALLS, { princ => $princ, pwd => $pwd };
        die "simulated kadmind failure\n" if $FAIL;
        return 1;
      };

    # Capture every emitted log line so we can assert the password never leaks.
    *t::TestStdLogger::logprint = sub {
        my ( $level, $message ) = @_;
        push @LOGS, "[$level] $message";
    };
}

# ===========================================================================
# 1. Real login (password present) -> principal is provisioned end-to-end
# ===========================================================================
@CALLS = ();
my $id = $op->login('dwho');
ok( $id, 'Login succeeded and returned a session cookie' );
is( scalar @CALLS, 1, 'Exactly one provisioning call on real login' );
is( $CALLS[0]->{princ}, 'dwho@EXAMPLE.COM', 'Principal mapped to <uid>@REALM' );
is( $CALLS[0]->{pwd},   'dwho',             'Cleartext password passed to backend' );
count(4);

# ===========================================================================
# 2. Cookie SSO (no re-auth) -> no kadmin call (silent no-op)
# ===========================================================================
@CALLS = ();
ok(
    $res = $op->_get(
        '/',
        cookie => "lemonldap=$id",
        accept => 'text/html',
    ),
    'GET / with an existing session cookie'
);
is( scalar @CALLS, 0, 'No provisioning on cookie SSO (no cleartext password)' );
count(2);

# ===========================================================================
# 3. kadmind failure -> authentication still succeeds (non-blocking)
# ===========================================================================
{
    @CALLS = ();
    @LOGS  = ();
    local $FAIL = 1;
    my $id2 = $op->login('rtyler');
    ok( $id2, 'Login still succeeds even though kadmind provisioning failed' );
    is( scalar @CALLS, 1, 'Provisioning was attempted' );
    ok( ( grep { /KrbProvisioning: failed to provision/ } @LOGS ),
        'Provisioning failure was logged at error level' );
    count(3);
}

# ===========================================================================
# 4. _principalFor: mapping and rejection of invalid logins
# ===========================================================================
is( $plugin->_principalFor('alice'),
    'alice@EXAMPLE.COM', '_principalFor builds <uid>@REALM' );
is( $plugin->_principalFor(''),       undef, 'empty login rejected' );
is( $plugin->_principalFor('a b'),    undef, 'login with space rejected' );
is( $plugin->_principalFor('a@b'),    undef, 'login with @ rejected' );
is( $plugin->_principalFor('a/b'),    undef, 'login with / rejected' );
is( $plugin->_principalFor('a"b'),    undef, 'login with double-quote rejected (query injection)' );
is( $plugin->_principalFor('a\\b'),   undef, 'login with backslash rejected' );
is( $plugin->_principalFor("a\tb"),   undef, 'login with control char rejected' );
is( $plugin->_principalFor('host$'),  'host$@EXAMPLE.COM', 'machine account ($) accepted' );
count(8);

# ===========================================================================
# 5. provision(): no-op guards via a lightweight fake request
# ===========================================================================
{
    no warnings 'redefine', 'once';
    # LLNG 3 keeps there the name of the choice ("Default" without any choice)
    *FakeReq::data       = sub {
        $_[0]->{data}->{_authChoice} //= 'Default';
        return $_[0]->{data};
    };
    *FakeReq::sessionInfo = sub { $_[0]->{sessionInfo} };
    *FakeReq::user        = sub { $_[0]->{user} };
    *FakeReq::authResult = sub { $_[0]->{authResult} // PE_OK };
}

# No cleartext password -> PE_OK, no call (federation / cookie path)
@CALLS = ();
my $req_nopwd = bless { user => 'dwho', sessionInfo => {}, data  => {} },
  'FakeReq';
is( $plugin->provision($req_nopwd), PE_OK, 'provision returns PE_OK with no password' );
is( scalar @CALLS, 0, 'no backend call when password is absent' );
count(2);

# Password present, valid login -> one call
@CALLS = ();
my $req_ok = bless {
    user        => 'dwho',
    sessionInfo => {},
    data        => { password => 's3cret' },
  },
  'FakeReq';
is( $plugin->provision($req_ok), PE_OK, 'provision returns PE_OK on success' );
is( scalar @CALLS, 1, 'one backend call when password present' );
is( $CALLS[0]->{princ}, 'dwho@EXAMPLE.COM', 'correct principal from fake req' );
count(3);

# No successful authentication in the request (a session refresh for example)
@CALLS = ();
$plugin->provision( bless {%$req_ok, authResult => 5}, 'FakeReq' );
is( scalar @CALLS, 0, 'no backend call if authentication failed' );
{
    no warnings 'redefine';
    local *FakeReq::authResult = sub { undef };
    $plugin->provision($req_ok);
    is( scalar @CALLS, 0, 'no backend call without authentication' );
}
count(2);

# Invalid login -> PE_OK, no call
@CALLS = ();
my $req_bad = bless {
    user        => 'evil user',
    sessionInfo => {},
    data        => { password => 's3cret' },
  },
  'FakeReq';
is( $plugin->provision($req_bad), PE_OK, 'provision returns PE_OK on invalid login' );
is( scalar @CALLS, 0, 'no backend call for an invalid login' );
count(2);

# A distinctive password (which cannot appear in the principal) must never be
# logged, even when provisioning fails and an error line is emitted.
{
    local $FAIL = 1;
    @LOGS = ();
    my $req_secret = bless {
        user        => 'dwho',
        sessionInfo => {},
        data        => { password => 'T0pS3cr3tValue' },
      },
      'FakeReq';
    is( $plugin->provision($req_secret), PE_OK, 'provision PE_OK despite failure' );
    ok( ( grep { /failed to provision principal dwho\@EXAMPLE\.COM/ } @LOGS ),
        'error logged with the principal name' );
    ok( !( grep { /T0pS3cr3tValue/ } @LOGS ),
        'password never appears in any log line' );
    count(3);
}

# ===========================================================================
# 6. The principal is the uid of the resolved entry, not the typed login
# ===========================================================================
{
    package Lemonldap::NG::Portal::UserDB::Demo;
    our %demoAccounts;
    $demoAccounts{alias} = { uid => 'owner', cn => 'Owner', mail => 'o@op.com' };
    $demoAccounts{nouid} = { cn => 'No uid', mail => 'n@op.com' };
}

@CALLS = ();
ok( $op->login('alias'), 'Login with another name than the uid' );
is( scalar @CALLS, 1, 'one provisioning call' );
is( $CALLS[0]->{princ}, 'owner@EXAMPLE.COM', 'principal is the resolved uid' );
count(3);

@CALLS = ();
@LOGS  = ();
ok( $op->login('nouid'), 'Login succeeds for an entry without uid' );
is( scalar @CALLS, 0, 'nothing is provisioned' );
is( scalar( grep { /^\[warn\].*attribute 'uid' not found/ } @LOGS ),
    1, 'one warning names the attribute' );
count(3);

{
    # _user is the typed login: it is not read from the entry
    local $plugin->conf->{krbPrincipalAttribute} = '_user';
    @CALLS = ();
    ok( $op->login('alias'), 'Login with krbPrincipalAttribute = _user' );
    is( scalar @CALLS, 0, 'the typed login is refused as a principal' );
    count(2);
}

# ===========================================================================
# 7. provision() with krbPrincipalAttribute: the principal is the variable that
#    the UserDB exports, never the typed login (GHSA-rjgx)
# ===========================================================================

# Minimal stand-in for a Net::LDAP::Entry
{
    package MockEntry;
    sub new       { my ( $c, %v ) = @_; bless {%v}, $c }
    sub get_value { return $_[0]->{ $_[1] } }
}

{
    local $plugin->conf->{krbPrincipalAttribute} = 'krbName';

    # What the UserDB exports for the entry that it has resolved
    no warnings 'redefine';
    my $exported;
    local *Lemonldap::NG::Portal::UserDB::Demo::setSessionInfo = sub {
        $_[1]->{sessionInfo}->{krbName} = $exported if defined $exported;
        return PE_OK;
    };

    my $attempt = sub {
        my ( $sessionInfo, %data ) = @_;
        @CALLS = ();
        my $req = bless {
            user        => 'attacker',
            sessionInfo => $sessionInfo,
            data        => { password => 's3cret', %data },
          },
          'FakeReq';
        is( $plugin->provision($req), PE_OK, 'provision returns PE_OK' );
        count(1);
        return $req;
    };

    $exported = 'realowner';
    my $req_attr = $attempt->( {} );
    is_deeply(
        \@CALLS,
        [ { princ => 'realowner@EXAMPLE.COM', pwd => 's3cret' } ],
        'principal taken from the exported variable, not the typed login'
    );
    is_deeply( $req_attr->{sessionInfo}, {},
        'the session data of the request is left untouched' );
    count(2);

    # The raw attribute of the entry never wins over the variable that has the
    # same name in the session, and never replaces it
    my $entry = MockEntry->new( krbName => 'other' );
    $attempt->( {}, ldapentry => $entry );
    is( $CALLS[0]->{princ}, 'realowner@EXAMPLE.COM',
        'the exported variable wins over the raw attribute' );
    $exported = undef;
    $attempt->( {}, ldapentry => $entry );
    is( scalar @CALLS, 0, 'an attribute that is not exported is ignored' );
    count(2);

    # A value which was there before the UserDB is asked is not one of the entry
    $attempt->( { krbName => 'other' } );
    is( scalar @CALLS, 0, 'a value already in the session data is ignored' );
    $exported = 'realowner';
    $attempt->( { krbName => 'other' } );
    is( $CALLS[0]->{princ}, 'realowner@EXAMPLE.COM', 'or replaced' );
    count(2);

    # A multi-valued attribute is ignored rather than stringified into a
    # garbage principal.
    $exported = [ 'realowner', 'other' ];
    $attempt->( {} );
    is( scalar @CALLS, 0, 'a multi-valued attribute is not provisioned' );
    count(1);

    # If the attribute cannot be resolved, provisioning is SKIPPED: it must not
    # silently fall back to the typed login (that was the vulnerability).
    $exported = undef;
    $attempt->( {} );
    is( scalar @CALLS, 0,
            'no provisioning and no fallback to the typed login when the '
          . 'attribute is unresolved' );
    count(1);
}

clean_sessions();
done_testing();
