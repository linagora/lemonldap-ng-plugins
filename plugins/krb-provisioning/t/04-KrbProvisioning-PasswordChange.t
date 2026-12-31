use warnings;
use Test::More;
use strict;
use IO::String;

# A password changed on the portal must reach Kerberos at once, through the
# passwordAfterChange hook: a user who signs in by Kerberos SSO never sends a
# password again, so the next-login resync would never come.

BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
}

require 't/test-lib.pm';

use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

my $plugin_class = 'Lemonldap::NG::Portal::Plugins::KrbProvisioning';

our @CALLS;
our @LOGS;
our $FAIL = 0;

my ( $op, $res );

ok(
    $op = LLNG::Manager::Test->new( {
            ini => {
                logLevel                  => 'warn',
                logger                    => 't::TestStdLogger',
                domain                    => 'op.com',
                portal                    => 'http://auth.op.com',
                authentication            => 'Demo',
                userDB                    => 'Same',
                passwordDB                => 'Demo',
                customPlugins             => '::Plugins::KrbProvisioning',
                krbProvisioningActivation => 1,
                krbRealm                  => 'EXAMPLE.COM',
                krbAdminServer            => 'kdc.example.com',
                krbServicePrincipal       => 'lemonldap/admin@EXAMPLE.COM',
                krbKeytab                 => '/nonexistent/krb.keytab',
            }
        }
    ),
    'Portal with KrbProvisioning and a password module initialized'
);
my $plugin = $op->p->loadedModules->{$plugin_class};
ok( $plugin, 'KrbProvisioning plugin is loaded' );
count(2);

# Installed after init: loading the plugin recompiles its subs.
{
    no warnings 'redefine', 'once';
    *Lemonldap::NG::Portal::Plugins::KrbProvisioning::_setKerberosPassword =
      sub {
        my ( $self, $princ, $pwd ) = @_;
        push @CALLS, { princ => $princ, pwd => $pwd };
        die "simulated kadmind failure\n" if $FAIL;
        return 1;
      };
    *t::TestStdLogger::logprint = sub {
        my ( $level, $message ) = @_;
        push @LOGS, "[$level] $message";
    };
}

sub changePassword {
    my ( $id, $old, $new, $confirm ) = @_;
    my $body = "oldpassword=$old&newpassword=$new&confirmpassword=$confirm";
    return $op->_post(
        '/', IO::String->new($body),
        cookie => "lemonldap=$id",
        accept => 'application/json',
        length => length($body),
    );
}

my $id = $op->login('dwho');
ok( $id, 'dwho is signed in' );
count(1);

# ===========================================================================
# 1. A successful change sets the Kerberos key to the new password
# ===========================================================================
@CALLS = ();
ok( $res = changePassword( $id, 'dwho', 'N3wPassw0rd', 'N3wPassw0rd' ),
    'Change the password in the password tab' );
count(1);
expectOK($res);
is( scalar @CALLS, 1, 'Exactly one provisioning call on a password change' );
is( $CALLS[0]->{princ}, 'dwho@EXAMPLE.COM', 'Principal mapped to <uid>@REALM' );
is( $CALLS[0]->{pwd}, 'N3wPassw0rd', 'The new password is set, not the old one' );
count(3);

# ===========================================================================
# 2. A change that fails before reaching the directory provisions nothing
# ===========================================================================
@CALLS = ();
ok( $res = changePassword( $id, 'dwho', 'One1', 'Other2' ),
    'Change the password with a confirmation that differs' );
count(1);
is( scalar @CALLS, 0, 'No provisioning when the change is refused' );
count(1);

# ===========================================================================
# 3. kadmind failure: the change still succeeds, the password is not logged
# ===========================================================================
{
    local $FAIL = 1;
    @CALLS = ();
    @LOGS  = ();
    ok( $res = changePassword( $id, 'dwho', 'T0pS3cr3tValue', 'T0pS3cr3tValue' ),
        'Change the password while kadmind fails' );
    count(1);
    expectOK($res);
    is( scalar @CALLS, 1, 'Provisioning was attempted' );
    ok( ( grep { /failed to provision principal dwho\@EXAMPLE\.COM/ } @LOGS ),
        'The failure is logged with the principal name' );
    ok( !( grep { /T0pS3cr3tValue/ } @LOGS ),
        'The password appears in no log line' );
    count(3);
}

# ===========================================================================
# 4. provisionAfterChange(): principal attribute and guards
# ===========================================================================
{
    no warnings 'redefine', 'once';
    # LLNG 3 keeps there the name of the choice ("Default" without any choice)
    *FakeReq::data = sub {
        $_[0]->{data}->{_authChoice} //= 'Default';
        return $_[0]->{data};
    };
    *FakeReq::sessionInfo = sub { $_[0]->{sessionInfo} };
    *FakeReq::user        = sub { $_[0]->{user} };
}

# As in the password tab, where the session is shared with sessionInfo
sub signedIn {
    my (%session) = @_;
    return bless {
        user        => 'dwho',
        data        => {},
        sessionInfo => \%session,
        userData    => \%session
      },
      'FakeReq';
}

@CALLS = ();
my $req = signedIn( uid => 'owner', _krbLogin => 'owner' );
is( $plugin->provisionAfterChange( $req, 'dwho', 's3cret', 'old' ),
    PE_OK, 'provisionAfterChange returns PE_OK' );
is( $CALLS[0]->{princ}, 'owner@EXAMPLE.COM',
    'Without krbPrincipalAttribute, the uid gives the principal' );
count(2);

{
    local $plugin->conf->{krbPrincipalAttribute} = 'krbName';
    @CALLS = ();
    $plugin->provisionAfterChange(
        signedIn( uid => 'owner', krbName => 'alice', _krbLogin => 'alice' ),
        'dwho', 's3cret', 'old' );
    is( $CALLS[0]->{princ}, 'alice@EXAMPLE.COM',
        'krbPrincipalAttribute is read from the signed-in user' );

    # Reset by mail: the data of the user are not those of the current session
    @CALLS = ();
    my $reset = bless {
        user        => 'dwho',
        data        => {},
        sessionInfo => { krbName => 'bob' },
        userData    => { krbName => 'alice' }
      },
      'FakeReq';
    $plugin->provisionAfterChange( $reset, 'dwho', 's3cret', 'old' );
    is( $CALLS[0]->{princ}, 'bob@EXAMPLE.COM',
        'or, in a reset, from what the UserDB has read' );

    # The session must describe the user recorded at login: otherwise it is an
    # old session, or the owner acts as somebody else
    foreach my $session (
        { uid     => 'dwho' },
        { uid     => 'dwho',  _krbLogin => 'dwho' },
        { krbName => 'alice' },
        { krbName => 'alice', _krbLogin => 'bob' },
      )
    {
        my $n = join ' ', map { "$_=$session->{$_}" } sort keys %$session;
        @CALLS = ();
        @LOGS  = ();
        is(
            $plugin->provisionAfterChange(
                signedIn(%$session), 'dwho', 's3cret', 'old'
            ),
            PE_OK,
            "PE_OK with $n"
        );
        is( scalar @CALLS, 0, "nothing provisioned with $n" );
        ok( ( grep { /session that is not tied to a principal/ } @LOGS ),
            "a warning is logged with $n" );
        count(3);
    }
    count(2);
}

# Reset by the REST server: only getUser has run, the UserDB is asked
@CALLS = ();
$plugin->provisionAfterChange(
    bless( { user => 'dwho', data => {}, sessionInfo => {} }, 'FakeReq' ),
    'typed', 's3cret' );
is( $CALLS[0]->{princ}, 'dwho@EXAMPLE.COM',
    'In a reset by REST, the principal comes from the UserDB' );

# Change forced during authentication: the user is not authenticated. LLNG sets
# the old password in data, even if it could not read it.
foreach my $old ( 'old', undef ) {
    @CALLS = ();
    $plugin->provisionAfterChange(
        bless( {
                user        => 'dwho',
                data        => { oldpassword => $old },
                sessionInfo => {}
            },
            'FakeReq'
        ),
        'dwho', 's3cret', $old
    );
    is( scalar @CALLS, 0, 'Nothing is provisioned by a forced change' );
}

count(3);

@CALLS = ();
is( $plugin->provisionAfterChange( $req, 'dwho', '', 'old' ),
    PE_OK, 'An empty password is a no-op' );
is(
    $plugin->provisionAfterChange(
        signedIn( uid => 'evil user', _krbLogin => 'evil user' ),
        'dwho', 's3cret', 'old'
    ),
    PE_OK,
    'An invalid principal name is a no-op'
);
is( scalar @CALLS, 0, 'No backend call for either' );
count(3);

clean_sessions();
done_testing();
