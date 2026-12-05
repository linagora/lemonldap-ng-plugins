# Kerberos on-the-fly provisioning plugin for LemonLDAP::NG
#
# At each *real* login (cleartext password present), this plugin (re)sets the
# Kerberos key of the user equal to the password just validated by the SSO,
# by talking to a kadmind service. This lets a dedicated MIT KDC issue tickets
# (kinit / Kerberos SSO) for users whose identities live in a separate, general
# LDAP directory that the KDC cannot delegate to at kinit time.
#
# It hooks `betweenAuthAndData`, which runs right after `authenticate` succeeds
# and BEFORE the second-factor gate (`secondFactor`) and `endAuth`. This is the
# only stage where success is already guaranteed AND $req->data->{password} is
# still populated: under MFA, the OTP is submitted in a *second* request that
# carries no password and only re-runs `buildCookie`+`endAuth`, so hooking
# `endAuth` would never provision MFA users. It is strictly NON-BLOCKING: any
# provisioning error is logged but never fails the SSO authentication. When
# there is no cleartext password (SSO cookie reuse, SAML/OIDC/SPNEGO
# federation) it is a silent no-op.
#
# It also hooks `passwordAfterChange`, so that a password changed on the
# portal -- in the password tab, or when the directory forces a change after a
# reset -- reaches Kerberos at once. Without it the key would only follow at
# the next password login, which never comes for a user who signs in by
# Kerberos SSO: such a sign-in carries no password.
#
# kadmind is reached through Authen::Krb5::Admin (libkadm5 bindings): the key is
# set in memory, no shell, no password on any command line. The module is a hard
# requirement (Debian: libauthen-krb5-admin-perl) -- init() refuses to load the
# plugin if it is missing.
#
# See SPEC: docs/llng-kerberos-provisioning-plugin.md (pure-kdc project).

package Lemonldap::NG::Portal::Plugins::KrbProvisioning;

use strict;
use Mouse;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

our $VERSION = '0.1.0';

extends 'Lemonldap::NG::Portal::Main::Plugin';

use constant name => 'KrbProvisioning';

# Hook: executed just after authentication succeeds and before the second
# factor / session finalization. At this stage $req->data->{password} still
# holds the cleartext password for password-based authentication modules, and
# the login is available as $req->{user}. See the file header for why this is
# preferred over endAuth (MFA compatibility).
use constant betweenAuthAndData => 'provision';

# Hook: executed after a password change on the portal succeeded, with the
# login and the new cleartext password.
use constant hook => { passwordAfterChange => 'provisionAfterChange' };

# INITIALIZATION

sub init {
    my ($self) = @_;

    # Hard dependency: without Authen::Krb5::Admin the plugin cannot do anything,
    # so refuse to load with a clear message rather than failing silently at
    # every login.
    unless ( eval { require Authen::Krb5; require Authen::Krb5::Admin; 1 } ) {
        $self->logger->error( 'KrbProvisioning requires Authen::Krb5::Admin '
              . '(Debian: libauthen-krb5-admin-perl); plugin disabled' );
        return 0;
    }

    # Required parameters: without them the plugin cannot reach kadmind.
    for my $key (qw(krbRealm krbAdminServer krbServicePrincipal krbKeytab)) {
        unless ( defined $self->conf->{$key} && length $self->conf->{$key} ) {
            $self->logger->error(
                "KrbProvisioning: missing required configuration '$key'");
            return 0;
        }
    }

    # The keytab must be readable by the portal process; warn (don't fail) so
    # that a transient mount issue doesn't disable the whole portal.
    my $keytab = $self->conf->{krbKeytab};
    unless ( -r $keytab ) {
        $self->logger->warn(
            "KrbProvisioning: keytab '$keytab' is not readable by the portal "
              . 'process; provisioning will fail until it is' );
    }

    return 1;
}

# RUNNING METHODS

# betweenAuthAndData hook
sub provision {
    my ( $self, $req ) = @_;

    # Resolve the login used to derive the principal. getUser has run, so the
    # resolved directory entry is in $req->data->{ldapentry} and $req->{user}
    # holds the typed login.
    #
    # When krbPrincipalAttribute is configured, take the principal name from
    # the RESOLVED entry (or from what the UserDB already wrote to sessionInfo),
    # never from the typed login, and skip provisioning if it cannot be
    # resolved. Deriving the principal from the typed login lets a user of
    # another password backend, or of an alternate login attribute, re-key
    # another person's principal before the portal even decides to grant the
    # session (GHSA-rjgx). Without the attribute, the principal is the login,
    # as before.
    my $attr  = $self->conf->{krbPrincipalAttribute};
    my $login = $req->{user};
    if ( defined $attr && length $attr ) {
        $login = $self->_principalAttr( $req, $attr );
        unless ( defined $login && length $login ) {
            $self->logger->debug( "KrbProvisioning: krbPrincipalAttribute "
                  . "'$attr' not resolved from the user entry; "
                  . "skipping provisioning" );
            return PE_OK;
        }
    }

    # Cleartext password. Absent on cookie SSO / federation (SAML, OIDC,
    # SPNEGO) -> nothing to provision, silent no-op.
    my $pwd = $req->data->{password};
    return PE_OK unless defined $pwd && length $pwd;

    $self->_provisionLogin( $login, $pwd );
    return PE_OK;    # ALWAYS non-blocking
}

# Resolve the single scalar value of $attr for this request. Prefer the
# resolved LDAP entry; fall back to what the UserDB wrote to sessionInfo when
# the entry exists but did not fetch the attribute (it is not in
# exportedVars/ldapExportedVars) or when there is no entry at all. A
# multi-valued attribute (an arrayref in sessionInfo) is rejected rather than
# stringified: a principal name is single-valued.
sub _principalAttr {
    my ( $self, $req, $attr ) = @_;
    my $entry = $req->data->{ldapentry};
    my $v;
    $v = $entry->get_value($attr) if $entry && $entry->can('get_value');
    $v = $req->{sessionInfo}->{$attr} unless defined $v && length $v;
    return undef if ref $v;
    return $v;
}

# passwordAfterChange hook: ($req, $user, $newPassword, $oldPassword)
sub provisionAfterChange {
    my ( $self, $req, $user, $pwd ) = @_;
    return PE_OK unless defined $pwd && length $pwd;

    # In the password tab the user is signed in: krbPrincipalAttribute comes
    # from the session. In the change forced after a reset, which happens
    # during authentication, it may come from what the UserDB has read so
    # far; otherwise the login. Unlike provision() this falls back to $user
    # rather than failing closed: here the user is already authenticated as
    # themselves (the password-tab login, or the reset flow's resolved
    # sessionInfo->{_user}), so deriving the principal from $user re-keys
    # their own principal, not a victim's — the GHSA-rjgx vector does not
    # apply. A multi-valued attribute is still ignored rather than stringified.
    my $attr = $self->conf->{krbPrincipalAttribute};
    my $login = $user;
    if ( defined $attr && length $attr ) {
        my $userData = eval { $req->userData } || {};
        for my $info ( $userData, $req->{sessionInfo} || {} ) {
            my $v = $info->{$attr};
            next if ref $v;
            if ( defined $v && length $v ) {
                $login = $v;
                last;
            }
        }
    }

    $self->_provisionLogin( $login, $pwd );
    return PE_OK;    # ALWAYS non-blocking: the password has changed already
}

# Set the key of the principal derived from $login to $pwd. Errors are logged
# (never the password) and swallowed: a provisioning failure must NEVER break
# the SSO authentication or the password change.
sub _provisionLogin {
    my ( $self, $login, $pwd ) = @_;

    unless ( defined $login && length $login ) {
        $self->logger->debug(
            'KrbProvisioning: no login available, skipping provisioning');
        return;
    }

    my $princ = $self->_principalFor($login);
    unless ( defined $princ ) {
        $self->logger->debug( "KrbProvisioning: cannot build a valid Kerberos "
              . "principal from login '$login', skipping" );
        return;
    }

    eval {
        $self->_setKerberosPassword( $princ, $pwd );
        1;
    } or do {
        my $err = $@ || 'unknown error';
        chomp $err;
        $self->logger->error(
            "KrbProvisioning: failed to provision principal $princ: $err");
    };
    return;
}

# IDENTITY -> PRINCIPAL MAPPING

# Build the Kerberos principal name from a login, or return undef if the login
# is empty or holds characters that are invalid in a principal component.
sub _principalFor {
    my ( $self, $login ) = @_;
    return undef unless defined $login && length $login;

    # Strict allowlist rather than a blocklist: a login becomes a Kerberos
    # principal component. Only accept characters that are unambiguous there --
    # letters, digits, dot, underscore, hyphen, plus a trailing '$' for machine
    # accounts. This rejects whitespace, '@', '/', NUL, quotes, backslashes and
    # any control/metacharacter that has no business in a principal name.
    return undef unless $login =~ /\A[A-Za-z0-9._-]+\$?\z/;

    my $fmt = $self->conf->{krbPrincipalFormat} || '%s@%s';
    return sprintf( $fmt, $login, $self->conf->{krbRealm} );
}

# KADMIND BACKEND DISPATCH

# Run the kadmind operation under a hard time budget so that an unresponsive
# kadmind (or the Kerberos LDAP behind it) can never delay -- let alone block --
# the login. The work runs in a forked child; the parent waits at most
# krbConnectTimeout seconds, then SIGKILLs the child's whole process group.
#
# Why fork rather than a plain alarm(): the preferred Authen::Krb5::Admin
# backend is an XS call into libkadm5; Perl safe-signals cannot interrupt a
# blocking C syscall, so alarm() alone would not unblock a hung RPC. SIGKILL on
# a separate process does. Any failure (timeout, fork error, backend error) is
# thrown and caught by _provisionLogin(), whose callers always return PE_OK.
sub _setKerberosPassword {
    my ( $self, $princ, $pwd ) = @_;

    my $timeout = $self->conf->{krbConnectTimeout} || 5;
    require POSIX;

    # Pipe to carry the child's detailed error message back to the parent, so
    # all logging stays in one place.
    pipe( my $rdr, my $wtr ) or die "pipe failed: $!\n";

    my $pid = fork();
    die "fork failed: $!\n" unless defined $pid;

    unless ($pid) {

        # CHILD: isolate in its own session/process group so the parent can
        # reap any kadmin grandchild too. POSIX::_exit avoids running END/DESTROY
        # blocks, which would otherwise disturb the portal's shared resources.
        close $rdr;
        POSIX::setsid();
        my $rc = 0;
        eval {
            $self->_setViaKrb5Admin( $princ, $pwd );
            1;
        } or do {
            my $e = $@ || 'unknown error';
            chomp $e;
            print {$wtr} $e;
            $rc = 1;
        };
        close $wtr;
        POSIX::_exit($rc);
    }

    # PARENT: bound the wait. alarm() interrupts waitpid() (a Perl-level wait),
    # which is enough here because the blocking work lives in the child.
    close $wtr;
    my $childErr = '';
    my $timedOut = 0;
    {
        local $SIG{ALRM} = sub { die "alarm\n" };
        eval {
            alarm $timeout;
            waitpid( $pid, 0 );
            local $/;
            $childErr = <$rdr> // '';    # small message, EOF is immediate
            alarm 0;
            1;
        } or do { $timedOut = 1 };
        alarm 0;
    }
    close $rdr;

    if ($timedOut) {
        kill 'KILL', $pid;     # the child itself...
        kill 'KILL', -$pid;    # ...and any kadmin grandchild in its group
        waitpid( $pid, 0 );
        die "kadmind did not respond within ${timeout}s\n";
    }

    if ( $? != 0 ) {
        die( ( length $childErr ) ? "$childErr\n" : "kadmin failed\n" );
    }
    return 1;
}

# kadmind backend: Authen::Krb5::Admin (libkadm5), entirely in memory.
sub _setViaKrb5Admin {
    my ( $self, $princ, $pwd ) = @_;

    require Authen::Krb5;
    require Authen::Krb5::Admin;
    Authen::Krb5::Admin->import(qw(:constants));

    Authen::Krb5::init_context();

    # Target the configured kadmind explicitly rather than relying on the
    # system krb5.conf / DNS. krbAdminServer is "host[:port]".
    my ( $host, $port ) = split /:/, $self->conf->{krbAdminServer}, 2;
    my $config = Authen::Krb5::Admin::Config->new;
    $config->realm( $self->conf->{krbRealm} );
    $config->admin_server($host) if defined $host && length $host;
    $config->kadmind_port( int $port ) if defined $port && length $port;

    # Authenticate to kadmind with the service principal via the keytab.
    my $handle = Authen::Krb5::Admin->init_with_skey(
        $self->conf->{krbServicePrincipal},
        $self->conf->{krbKeytab},
        Authen::Krb5::Admin::KADM5_ADMIN_SERVICE(),
        $config,
    ) or die "kadm5 init failed: " . Authen::Krb5::Admin::error() . "\n";

    my $kprinc = Authen::Krb5::parse_name($princ)
      or die "cannot parse principal $princ\n";

    if ( $handle->get_principal($kprinc) ) {

        # Principal exists -> resync its key on every login.
        $handle->chpass_principal( $kprinc, $pwd )
          or die "cpw failed: " . Authen::Krb5::Admin::error() . "\n";
        $self->logger->debug("KrbProvisioning: cpw $princ (resync)");
    }
    else {
        # Principal missing -> create it with this password.
        my $pr = Authen::Krb5::Admin::Principal->new;
        $pr->principal($kprinc);
        my $policy = $self->conf->{krbDefaultPolicy};
        if ( defined $policy && length $policy ) {
            $pr->policy($policy);
            $handle->create_principal( $pr, $pwd,
                Authen::Krb5::Admin::KADM5_PRINCIPAL()
                  | Authen::Krb5::Admin::KADM5_POLICY() )
              or die "addprinc failed: "
              . Authen::Krb5::Admin::error() . "\n";
        }
        else {
            $handle->create_principal( $pr, $pwd )
              or die "addprinc failed: "
              . Authen::Krb5::Admin::error() . "\n";
        }
        $self->userLogger->info(
            "KrbProvisioning: created Kerberos principal $princ");
    }

    return 1;
}

1;
