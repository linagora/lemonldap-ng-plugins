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
# It also hooks `passwordAfterChange`, so that a password changed in the
# password tab or in a reset by mail reaches Kerberos at once. Without it the
# key would only follow at the next password login, which never comes for a user
# who signs in by Kerberos SSO: such a sign-in carries no password. This hook
# only works with a single backend. The key it sets is the one of the user who
# signed in: the principal name is kept in the session as _krbLogin at each
# login, with or without a password.
#
# The principal always comes from the user entry that LLNG resolved, never from
# the login typed in the form. That is not enough with Choice or Combination,
# where the entries of two directories may carry the same name: there, only the
# backends listed in krbProvisioningBackends provision, and only in the request
# that verified the password. Later, LLNG may resolve the user in another
# backend and rewrite the session, so nothing tells for sure whose password has
# been changed.
#
# kadmind is reached through Authen::Krb5::Admin (libkadm5 bindings): the key is
# set in memory, no shell, no password on any command line. The module is a hard
# requirement (Debian: libauthen-krb5-admin-perl) -- init() refuses to load the
# plugin if it is missing.
#
# See SPEC: docs/llng-kerberos-provisioning-plugin.md (pure-kdc project).

package Lemonldap::NG::Portal::Plugins::KrbProvisioning;

use strict;
use JSON;
use Mouse;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

our $VERSION = '0.1.0';

extends 'Lemonldap::NG::Portal::Main::Plugin';

use constant name => 'KrbProvisioning';

# Hook: executed just after authentication succeeds and before the second
# factor / session finalization. At this stage $req->data->{password} still
# holds the cleartext password for password-based authentication modules. See
# the file header for why this is preferred over endAuth (MFA compatibility).
use constant betweenAuthAndData => 'provision';

# Entry point: executed when the UserDB has just filled the session data, before
# the macros.
use constant afterSub => { setSessionInfo => 'recordLogin' };

# Hook: executed after a password change on the portal succeeded, with the
# login and the new cleartext password.
use constant hook => { passwordAfterChange => 'provisionAfterChange' };

# Backends allowed to provision, as a hash. Undefined when LLNG has a single
# backend: there is nothing to select then.
has backends => ( is => 'rw' );

# Separators that LLNG may use to join the values of an attribute
has separators => ( is => 'rw', default => sub { [] } );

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

    # With several backends, provision only from those the administrator
    # listed. An empty list disables provisioning, not the portal: returning 0
    # here would prevent it from starting.
    my @list = grep { length }
      split /[\s,]+/, $self->conf->{krbProvisioningBackends} // '';
    if ( $self->_isMultiple(qw(authentication userDB)) ) {
        my %known = map { %{ $self->conf->{$_} || {} } }
          qw(authChoiceModules combModules);
        $self->logger->warn( "KrbProvisioning: unknown backend '$_' in "
              . 'krbProvisioningBackends, ignored' )
          foreach grep { !$known{$_} } @list;
        $self->backends( { map { $_ => 1 } grep { $known{$_} } @list } );
        $self->logger->error( 'KrbProvisioning: krbProvisioningBackends must '
              . 'list a declared backend with Choice or Combination; no '
              . 'Kerberos principal will be provisioned until it does' )
          unless %{ $self->backends };
    }
    elsif (@list) {
        $self->logger->info( 'KrbProvisioning: krbProvisioningBackends is '
              . 'ignored, there is a single authentication backend' );
    }

    # The parameters of a backend may replace the global separator
    my @over = map { $_->{over} } values %{ $self->conf->{combModules} || {} };
    push @over, map {
        eval { JSON::from_json( ( split /;\s*/ )[5] ) }
    } values %{ $self->conf->{authChoiceModules} || {} };
    $self->separators( [
            map  { $_->{multiValuesSeparator} // '' } $self->conf,
            grep { ref eq 'HASH' && exists $_->{multiValuesSeparator} } @over
        ]
    );

    # Lasting refusals: at run time, they are only logged at debug level
    my $opt   = 'proxyAuthServiceImpersonation';
    my @types = (
        @{ $self->conf }{qw(authentication userDB)},
        ( map { ( split /;\s*/ )[ 0, 1 ] }
              values %{ $self->conf->{authChoiceModules} || {} } ),
        ( map { $_->{type} } values %{ $self->conf->{combModules} || {} } ),
    );
    $self->logger->warn( "KrbProvisioning: $opt is set, users of the Proxy "
          . 'module will not be provisioned' )
      if ( grep { ( $_ // '' ) eq 'Proxy' } @types )
      and grep { ref eq 'HASH' && $_->{$opt} } $self->conf, @over;
    $self->logger->notice( 'KrbProvisioning: several backends, a password '
          . 'changed on the portal will reach Kerberos at the next password '
          . 'login only' )
      if $self->_isMultiple(qw(authentication userDB passwordDB));

    return 1;
}

# RUNNING METHODS

# betweenAuthAndData hook
sub provision {
    my ( $self, $req ) = @_;
    my $res = $req->authResult;
    my $ok =
         defined $res
      && $res == PE_OK
      && $self->_module( $req, 'auth' )
      && $self->_module( $req, 'user' )
      && !$self->_proxySpoofs($req);

    # Tell recordLogin() that it runs for the user who has just signed in
    $req->data->{_krbSignIn} = 1 if $ok && !$self->backends;

    # Cleartext password. Absent on cookie SSO / federation (SAML, OIDC,
    # SPNEGO) -> nothing to provision, silent no-op.
    my $pwd = $req->data->{password};
    return PE_OK unless defined $pwd && length $pwd;
    unless ($ok) {
        $self->_refused('no successful authentication in this request');
        return PE_OK;
    }
    my @verifiers = $self->_passwordVerifiers($req) or return PE_OK;
    return PE_OK unless $self->_backendAllowed($req);

    # When a scheme of Combination fails, Auth::LDAP may reuse the DN it has
    # found: the password may then be the one of another entry
    my $ldap = grep { $_->isa('Lemonldap::NG::Portal::Auth::LDAP') } @verifiers;
    if ( $ldap && $self->_schemeFailed($req) && !$self->_userInLdap($req) ) {
        $self->_refused('unable to tell which entry the password belongs to');
        return PE_OK;
    }

    $self->_provisionLogin( $self->_loginFromEntry($req), $pwd );
    return PE_OK;    # ALWAYS non-blocking
}

# afterSub entry point. Single backend: keep the principal name of the user who
# signs in, for the password tab. Impersonation, ContextSwitching and /refresh
# also read user data, but authenticate nobody: only provision() sets the flag.
# Otherwise drop the variable, that a remote server may have sent; /refresh
# then restores the previous one.
sub recordLogin {
    my ( $self, $req ) = @_;
    my $info = $req->{sessionInfo};
    delete $info->{_krbLogin};
    if ( delete $req->data->{_krbSignIn} ) {
        my $login = $self->_scalarAttr($info);
        $info->{_krbLogin} = $login if defined $login;
    }
    return PE_OK;
}

# passwordAfterChange hook: ($req, $user, $newPassword, $oldPassword)
sub provisionAfterChange {
    my ( $self, $req, $user, $pwd ) = @_;
    return PE_OK unless defined $pwd && length $pwd;

    # With several backends, the choice may come from a request parameter, or
    # from a session rewritten by /refresh. Wait for the next password login.
    if ( $self->_isMultiple(qw(authentication userDB passwordDB)) ) {
        $self->_refused('password change with several backends');
        return PE_OK;
    }

    # Change forced during authentication: the user is not authenticated yet,
    # and LLNG does not always check the old password. It never opens a session
    # there, so the user signs in with the new password just after. The key of
    # data exists even if the old password could not be read.
    my $data = $req->data;
    if ( exists $data->{oldpassword} && !$self->_isSignedIn($req) ) {
        $self->_refused('password change before authentication');
        return PE_OK;
    }

    # With ldapGetUserBeforePasswordChange, LLNG searches for the user again and
    # may change another entry than the one of the session
    my $info = $req->{sessionInfo} || {};
    if ( $data->{dn} && $info->{_dn} && $data->{dn} ne $info->{_dn} ) {
        $self->_refused('the changed entry is not the one of the session');
        return PE_OK;
    }

    # In the password tab, the session must still describe the user who signed
    # in. It does not when this user acts as somebody else (Impersonation,
    # ContextSwitching), or when /refresh has found another entry.
    my $login = $self->_scalarAttr($info);
    if ( $self->_isSignedIn($req) ) {
        my $owner = $info->{_krbLogin};
        unless ( defined $owner && defined $login && $owner eq $login ) {
            $self->logger->warn( 'KrbProvisioning: password changed in a '
                  . 'session that is not tied to a principal, skipping '
                  . 'provisioning (see the README)' );
            return PE_OK;
        }
    }

    # In a reset by mail, the UserDB has filled the session data. In a reset by
    # the REST server only getUser has run: ask the UserDB, as provision() does.
    # $user is the login, which may be the typed one: never use it.
    else {
        $login //= $self->_loginFromEntry($req);
    }

    $self->_provisionLogin( $login, $pwd );
    return PE_OK;    # ALWAYS non-blocking: the password has changed already
}

# True in the requests of a signed-in user: importHandlerData shares the
# session with sessionInfo.
sub _isSignedIn {
    my ( $self, $req ) = @_;
    return ( $req->{userData}
          && $req->{sessionInfo}
          && $req->{userData} == $req->{sessionInfo} );
}

# BACKEND SELECTION

# Since LLNG 3.0, a single service replaces the modules returned by
# _authentication() and _userDB(), and the Choice modules. It holds the modules
# of each choice.
sub _isService {
    my ($self) = @_;
    my $auth   = $self->p && $self->p->_authentication;
    return $auth && $auth->can('auth_modules');
}

# This service uses the choices as soon as they are declared
sub _isServiceWithChoices {
    my ($self) = @_;
    return $self->_isService && %{ $self->conf->{authChoiceModules} || {} };
}

# Module in charge of the authentication ("auth") or of the user data ("user")
# in this request. With LLNG 2, it may be Choice.
sub _module {
    my ( $self, $req, $type ) = @_;
    my $mod = $type eq 'auth' ? $self->p->_authentication : $self->p->_userDB;
    if ( $self->_isService ) {
        my $list   = $type eq 'auth' ? 'auth_modules' : 'userdb_modules';
        my $choice = $req->data->{_authChoice} // '';
        $mod = $mod && $mod->can($list) ? $mod->$list->{$choice} : undef;
    }
    return $mod
      if $mod
      and grep { $mod->isa("Lemonldap::NG::Portal::$_") }
      qw(Main::Auth Main::UserDB Lib::Choice);
    $self->logger->warn( "KrbProvisioning: unable to find the $type module of "
          . 'this request, skipping provisioning' );
    return undef;
}

# True if one of these parameters is set to Choice or Combination
sub _isMultiple {
    my ( $self, @keys ) = @_;
    return 1 if $self->_isServiceWithChoices;
    return
      grep { ( $self->conf->{$_} // '' ) =~ /^(?:Choice|Combination)$/ } @keys;
}

# Names in a value recorded by Auth::Combination::try(): "A", "A and B", or
# "[A, UserDB] and [B, UserDB]" (in _auth and in _userDB)
sub _combNames {
    my ( $self, $value ) = @_;
    return grep { length && $_ ne 'and' } split /[\s,\[\]]+/, $value // '';
}

# Proxy with proxyAuthServiceImpersonation lets the user open the remote session
# of somebody else: the entry is then not the one of the password. The remote
# portal does not tell, so refuse as soon as the option is set.
sub _proxySpoofs {
    my ( $self, $req ) = @_;
    my $opt  = 'proxyAuthServiceImpersonation';
    my $conf = $self->conf;
    my $info = $req->{sessionInfo} || {};
    my $res  = grep {
        (        $_->isa('Lemonldap::NG::Portal::Auth::Proxy')
              || $_->isa('Lemonldap::NG::Portal::UserDB::Proxy') )
          && $_->conf->{$opt}
      } grep { $_ } ( map { $self->_module( $req, $_ ) } qw(auth user) ),
      map { @{ $req->data->{$_} || [] } } qw(enabledMods0 enabledMods1);
    foreach ( map { $self->_combNames( $info->{$_} ) } qw(_auth _userDB) ) {
        my $def = ( $conf->{combModules} || {} )->{$_} or next;
        next unless ( $def->{type} // '' ) eq 'Proxy';
        $res ||= { %$conf, %{ $def->{over} || {} } }->{$opt};
    }
    $self->_refused("$opt is set") if $res;
    return $res;
}

# $req->data->{password} is not always the password that was verified: the REST
# server sets it before authentication, and it remains there when a scheme of
# Combination fails and the next one uses a certificate or a Kerberos ticket.
# Return the modules that verified the password: these all extend _WebForm.
sub _passwordVerifiers {
    my ( $self, $req ) = @_;
    my $ns   = 'Lemonldap::NG::Portal::Auth';
    my @mods = ( $self->_module( $req, 'auth' ) );
    my @verifiers;
    while (@mods) {
        my $mod = shift @mods or next;
        if ( $mod->isa("${ns}::Choice") ) {
            push @mods, @{ $req->data->{enabledMods0} || [] };
        }
        elsif ( $mod->isa("${ns}::Combination") ) {

            # Drop the UserDB names
            my $auth = ( $req->{sessionInfo}->{_auth} // '' ) =~ s/,[^\]]*//gr;
            foreach my $name ( $self->_combNames($auth) ) {
                my $def  = $self->conf->{combModules}->{$name} || {};
                my $type = $def->{type} or next;
                my $mod  = "${ns}::$type";
                if ( $type eq 'Custom' ) {
                    $mod =
                         ( $def->{over} || {} )->{customAuth}
                      || $self->conf->{customAuth}
                      || next;
                    $mod = "Lemonldap::NG::Portal$mod" if $mod =~ /^::/;
                }
                push @mods, $mod;
            }
        }

        # These two use the form for something else than a password
        elsif ( $mod->isa("${ns}::_WebForm")
            and !$mod->isa("${ns}::GPG")
            and !$mod->isa("${ns}::WebAuthn") )
        {
            push @verifiers, $mod;
        }
    }
    $self->_refused('the password was not verified') unless @verifiers;
    return @verifiers;
}

# True if the UserDB of the current scheme of Combination searches in LDAP: it
# has then replaced the DN left by a failed scheme
sub _userInLdap {
    my ( $self, $req ) = @_;

    # Drop the authentication names
    my $user = ( $req->{sessionInfo}->{_userDB} // '' ) =~ s/\[[^,\]]*,/[/gr;
    foreach my $name ( $self->_combNames($user) ) {
        my $type = ( $self->conf->{combModules}->{$name} || {} )->{type} // '';
        my $mod =
          $type eq 'Choice'
          ? ( $req->data->{enabledMods1} || [] )->[0]
          : "Lemonldap::NG::Portal::UserDB::$type";
        return 1 if $mod && $mod->isa('Lemonldap::NG::Portal::Lib::LDAP');
    }
    return 0;
}

# With Choice or Combination, tell whether every backend involved in this
# request is listed in krbProvisioningBackends. The names are the ones LLNG
# recorded: _choice, set by Lib::Choice::checkChoice(), and _auth and _userDB,
# set by Auth::Combination::try(). A backend that cannot be determined is
# refused. To be called in the request that verified the password only.
#
# One may contain the other: a choice may be a Combination, and a module of a
# Combination may be Choice. Both names are needed then.
sub _backendAllowed {
    my ( $self, $req ) = @_;
    my $allowed = $self->backends or return 1;
    return 0 unless %$allowed;

    my $info  = $req->{sessionInfo} || {};
    my @types = grep { defined } @{ $self->conf }{qw(authentication userDB)};
    push @types, 'Choice' if $self->_isServiceWithChoices;
    my %done;
    while ( defined( my $type = shift @types ) ) {
        next unless $type =~ /^(?:Choice|Combination)$/;
        next if $done{$type}++;
        my ( @names, @modules );
        if ( $type eq 'Choice' ) {
            my $choice = $info->{_choice} // '';
            return $self->_refused('the modules used are not in this choice')
              unless $self->_choiceUsed( $req, $choice );
            @names = ($choice);
            my $def = $self->conf->{authChoiceModules}->{$choice} // '';
            @modules = ( split /;\s*/, $def )[ 0, 1 ];
        }
        else {
            my @auth = $self->_combNames( $info->{_auth} );
            my @user = $self->_combNames( $info->{_userDB} );
            @names = ( @auth, @user ) if @auth and @user;
            @modules =
              map { ( $self->conf->{combModules}->{$_} || {} )->{type} } @names;
        }
        return $self->_refused("no backend recorded by $type")
          unless grep { length } @names;
        foreach my $name (@names) {
            return $self->_refused("backend '$name' is not listed")
              unless $allowed->{$name};
        }
        push @types, grep { defined } @modules;
    }
    return 1;
}

# Lib::Choice records the name each time it is called, but keeps the module of
# the first call: check that the modules really used are those of $choice. Since
# LLNG 3.0, the modules are always those of the name kept in data.
sub _choiceUsed {
    my ( $self, $req, $choice ) = @_;
    return length $choice && ( $req->data->{_authChoice} // '' ) eq $choice
      if $self->_isService;
    my $used = 0;
    my @kind = qw(Auth UserDB);
    foreach my $i ( 0, 1 ) {
        my $mod = $req->data->{"enabledMods$i"} or next;
        my $all =
          $self->p->loadedModules->{"Lemonldap::NG::Portal::$kind[$i]::Choice"};
        my $expected = $all && $all->modules->{$choice} or return 0;
        return 0 unless $mod->[0] == $expected;
        $used++;
    }
    return $used;
}

# Not an error: this is what happens at each login from the other backends
sub _refused {
    my ( $self, $reason ) = @_;
    $self->logger->debug("KrbProvisioning: $reason, skipping provisioning");
    return 0;
}

# True when Combination has already given up on a scheme in this request: what
# that scheme stored may still be there.
sub _schemeFailed {
    my ( $self, $req ) = @_;
    return ( $req->data->{dataKeep} || {} )->{combinationTry};
}

# USER ENTRY -> LOGIN

# Attribute that holds the principal name
sub _attr {
    my $attr = $_[0]->conf->{krbPrincipalAttribute};
    return defined $attr && length $attr ? $attr : 'uid';
}

# Value of the attribute in $info, undef if it is missing. Several values are
# rejected, be they in an array or joined by LLNG: a principal name is
# single-valued, and nothing tells which one is the user's. _user is the typed
# login, and _whatToTrace is built from it by default: they do not come from
# the user entry.
sub _scalarAttr {
    my ( $self, $info ) = @_;
    my $attr = $self->_attr;
    return undef if $attr =~ /^_(?:user|whatToTrace)$/;
    my $v = $info->{$attr};
    return undef unless defined $v && length $v && !ref $v;
    return undef if grep { index( $v, $_ ) >= 0 } @{ $self->separators };
    return $v;
}

# Read the attribute from the user entry when only getUser has run. Each UserDB
# keeps its entry in its own place: call the setSessionInfo() of the active
# UserDB on a copy, then drop the copy.
sub _loginFromEntry {
    my ( $self, $req ) = @_;
    my $db   = $self->_module( $req, 'user' ) or return undef;
    my $data = $req->data;
    my $info = { %{ $req->{sessionInfo} || {} } };
    delete $info->{ $self->_attr };

    # Combination does not return an error when it fails: it sets "continue"
    # and changes the steps, to try the next scheme. Proxy sets a flag in data.
    # Neither must reach the real request.
    my $ok = eval {
        local $req->{sessionInfo} = $info;
        local $req->{data} =
          { %$data, dataKeep => { %{ $data->{dataKeep} || {} } } };
        local $req->{steps}    = $req->{steps};
        local $req->{continue} = 0;
        my $res = $db->setSessionInfo($req);
        $res == PE_OK && !$req->{continue};
    };
    $self->logger->debug("KrbProvisioning: unable to read the user entry: $@")
      if $@;
    return undef unless $ok;

    return $self->_scalarAttr($info);
}

# Set the key of the principal derived from $login to $pwd. Errors are logged
# (never the password) and swallowed: a provisioning failure must NEVER break
# the SSO authentication or the password change.
sub _provisionLogin {
    my ( $self, $login, $pwd ) = @_;

    unless ( defined $login && length $login ) {
        $self->logger->warn( "KrbProvisioning: attribute '"
              . $self->_attr
              . "' not found in the user entry, or not single-valued, "
              . 'skipping provisioning '
              . '(check krbPrincipalAttribute and the exported variables)' );
        return;
    }

    my $princ = $self->_principalFor($login);
    unless ( defined $princ ) {
        $login =~ s/[^\x20-\x7E]/?/g;
        $self->logger->info( "KrbProvisioning: cannot build a valid Kerberos "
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
