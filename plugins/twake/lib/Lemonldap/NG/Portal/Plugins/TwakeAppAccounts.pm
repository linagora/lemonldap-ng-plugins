package Lemonldap::NG::Portal::Plugins::TwakeAppAccounts;

use strict;
use Crypt::URandom ();
use Digest::SHA    qw(hmac_sha256_hex sha256);
use MIME::Base64   qw/encode_base64/;
use Mouse;
use Net::LDAP::Constant qw(
  LDAP_ALREADY_EXISTS
  LDAP_BUSY
  LDAP_NO_SUCH_ATTRIBUTE
  LDAP_NO_SUCH_OBJECT
  LDAP_TYPE_OR_VALUE_EXISTS
);
use Net::LDAP::Util qw(escape_dn_value escape_filter_value);
use String::Random;
use Time::HiRes qw(usleep);

use Lemonldap::NG::Portal::Main::Constants qw(
  PE_ERROR
  PE_LDAPCONNECTFAILED
  PE_LDAPERROR
  PE_OK
);

# CONSTANTS AND PARAMETERS
use constant MAX_ACCOUNTS => 5;

# Tries to change the Outlook entry, which parallel requests may update too
use constant MAX_TRIES => 10;

our $prefix = __PACKAGE__;

# Inheritance
extends qw(
  Lemonldap::NG::Portal::Lib::LDAP
  Lemonldap::NG::Portal::Main::Plugin
);

# INTERFACE
use constant betweenAuthAndData => 'keepDelegation';

# Properties
has validTokens => ( is => 'rw' );

has fieldsToMap =>
  ( is => 'rw', default => sub { [qw(cn displayName mail sn)] } );

# Password entropy
# Every secret and identifier is drawn from the system CSPRNG, never from
# Perl's rand().

# Uniform integer in [0, $n), for $n <= 65536 (rejection sampling)
sub _randInt {
    my ($n) = @_;
    my $limit = 65536 - ( 65536 % $n );
    while (1) {
        my $value = unpack 'n', Crypt::URandom::urandom(2);
        return $value % $n if $value < $limit;
    }
}

# Fisher-Yates shuffle
sub _shuffle {
    my @list = @_;
    for ( my $i = $#list ; $i > 0 ; $i-- ) {
        my $j = _randInt( $i + 1 );
        @list[ $i, $j ] = @list[ $j, $i ];
    }
    return @list;
}

our $gen = String::Random->new( rand_gen => \&_randInt );
$gen->set_pattern(
    A => [
        'A' .. 'H',
        qw(J K M N),
        'P' .. 'Z',
        'a' .. 'h',
        qw(j k m n),
        'p' .. 'z',
        '2' .. '9'
    ]
);

$gen->set_pattern( S => [qw[@ ( ) / : ; ! ?]] );

# INITIALIZATION METHOD
sub init {
    my ($self) = @_;

    unless ( $self->conf->{twakeAppLdapBranch} ) {
        $self->logger->error('Missing twakeAppLdapBranch');
        return 0;
    }

    if ( my $raw = $self->conf->{twakeAdminTokens} ) {
        my @tokens = grep { length } split /[;,\s]+/, $raw;
        if (@tokens) {
            my %digests;
            for my $token (@tokens) {

                # HTTP headers are bytes; a token read from a decoded
                # configuration may be a character string.
                my $bytes = $token;
                utf8::encode($bytes) if utf8::is_utf8($bytes);
                $digests{ sha256($bytes) } = 1;
            }
            $self->validTokens( \%digests );
        }
        else {
            $self->logger->error('twakeAdminTokens contains no token');
        }
    }
    if ( $self->conf->{twakeAppEntryFields} ) {
        $self->fieldsToMap(
            [
                grep { length }
                  split /[;,\s]+/, $self->conf->{twakeAppEntryFields}
            ]
        );
    }

    # Catch /deviceaccounts url and launch "deviceAccounts" metho
    $self->addAuthRoute(
        deviceaccounts => { '*' => 'deviceAccounts' },
        ['GET']
      )

      # If user isn't connected, create redirection after auth
      ->addUnauthRoute( deviceaccounts => 'connect', ['GET'] )

      # App accounts
      ->addAuthRoute(
        deviceaccounts => { list => 'listAccounts' },
        ['GET']
      )

      ->addAuthRoute(
        deviceaccounts => { add => 'addAccount', del => 'delAccount' },
        ['POST']
      )

      # App accounts for scripts
      ->addUnauthRoute(
        deviceaccounts => {
            add  => 'addAccountByToken',
            del  => 'delAccountByToken',
            list => 'listAccountsByToken'
        },
        ['POST']
      );
    return 1;
}

sub connect {
    my $portal = $_[0]->conf->{portal};
    $portal =~ s#/$##;
    return [
        302,
        [
                Location => $portal
              . '/?url='
              . encode_base64( $portal . '/deviceaccounts', '' )
        ],
        []
    ];
}

# Display IMAP accounts
#
# HTML response
sub deviceAccounts {
    my ( $self, $req ) = @_;

    return $self->p->sendHtml(
        $req,
        'displayAppAccounts',
        params => {
            AUTH_USER => $req->userData->{ $self->conf->{portalUserAttr} },
            TOKEN     => $self->pageToken($req),
        }
    );
}

sub listAccountsByToken {
    return $_[0]->apiCall( $_[1], 'listAccounts' );
}

sub listAccounts {
    my ( $self,     $req ) = @_;
    my ( $accounts, $err ) = $self->getAccounts($req);
    return $err unless $accounts;
    return $self->p->sendJSONresponse( $req, $accounts );
}

# Add an IMAP account
#
# Called by the page, or by apiCall() for the token API
#
# @param token
# @return new uid
sub addAccountByToken {
    return $_[0]->apiCall( $_[1], 'addAccount' );
}

sub addAccount {
    my ( $self, $req ) = @_;

    my $query = $req->jsonBodyToObj;

    return $self->sendError( $req, 'Bad content', PE_ERROR, 400 )
      unless ref $query eq 'HASH';

    if ( my $refused = $self->checkUserRequest( $req, $query ) ) {
        return $refused;
    }

    # HIDDEN__ marks an account created by the token API. A user must not be
    # able to create one: it would stay invisible in the list and bypass the
    # account limit.
    if ( !$req->data->{skipMaxAccounts}
        and defined $query->{name}
        and ( ref $query->{name} or $query->{name} =~ /^\s*HIDDEN__/i ) )
    {
        return $self->sendError( $req, 'Bad name', PE_ERROR, 400 );
    }

    my ( $accounts, $err, $total ) = $self->getAccounts($req);
    return $err unless $accounts;
    return $self->sendError( $req, 'Too many accounts', PE_ERROR, 400 )
      if !$req->data->{skipMaxAccounts}
      and ( $total // scalar(@$accounts) ) >= MAX_ACCOUNTS;
    my @uids = map { $_->{uid} } @$accounts;

    my $newAccount;

    #my $gen = String::Random->new;
    do {
        $newAccount = $gen->randpattern( 'c' . 'n' x 8 );
    } while ( grep { $_ eq $newAccount } @uids );

    my $uid = $req->userData->{uid} . "_$newAccount";
    if ( $req->data->{skipMaxAccounts} ) {
        $query->{name} =~ s/^HIDDEN__// if defined $query->{name};
        $query->{name} = 'HIDDEN__' . ( $query->{name} // '' );
    }
    my $newEntry = [
        objectclass => ['inetOrgPerson'],
        ( $query->{name} ? ( description => $query->{name} ) : () ),
    ];
    foreach ( @{ $self->fieldsToMap } ) {
        push @$newEntry, $_ => $req->userData->{$_}
          if defined $req->userData->{$_};
    }

    # 4 blocks of 4 random chars, separated by "-"
    my $newPwd = join '-', _shuffle map {
        join '', _shuffle split //,
          $gen->randpattern(
            ( $_ < 2 or ( $_ == 3 && _randInt(2) ) > 0 ) ? 'AASA' : 'AAAA' )
    } ( 1 .. 4 );

    my $ldapPwd = $self->ldapPwd($newPwd);
    push @$newEntry, userPassword => $ldapPwd;
    my @outlookEntry;
    for ( my $i = 0 ; $i < @$newEntry ; $i += 2 ) {
        push @outlookEntry, $newEntry->[$i], $newEntry->[ $i + 1 ]
          unless $newEntry->[$i] eq 'uid';
    }
    push @$newEntry, uid => $uid;
    my $mesg = $self->ldap->add(
        'uid=' . escape_dn_value($uid) . ','
          . $self->conf->{twakeAppLdapBranch},
        attrs => $newEntry
    );
    return $self->sendError( $req,
        "$prefix LDAP Add error " . $mesg->code . ': ' . $mesg->error,
        PE_LDAPERROR )
      if $mesg->code;

    if ( my $refused = $self->checkLimitAfterAdd( $req, $uid ) ) {
        return $refused;
    }

    # Without the Outlook entry, the login by mail given to the user would not
    # work. Nobody knows the new password yet: drop the account, the user tries
    # again.
    push @outlookEntry, uid => $req->userData->{mail};
    unless ( $self->addOutlookPwd( $req, $ldapPwd, \@outlookEntry ) ) {
        $self->dropNewAccount($uid);
        return $self->sendError( $req,
            "$prefix unable to update the Outlook account", PE_LDAPERROR );
    }

    # The list already shows the account: a parallel request may have deleted
    # it before its password was in the Outlook entry
    unless ( $self->accountExists($uid) ) {
        $self->delOutlookPwd( $req, $ldapPwd );
        $self->dropNewAccount($uid);
        return $self->sendError( $req, 'Account deleted by another request',
            PE_ERROR, 409 );
    }

    return $self->p->sendJSONresponse( $req,
        { uid => $uid, pwd => $newPwd, mail => $req->userData->{mail} } );
}

sub ldapPwd {
    my ( $self, $pwd ) = @_;
    my $salt = Crypt::URandom::urandom(8);
    my $sha  = Digest::SHA->new('sha1');
    $sha->add( $pwd . $salt );
    my $digest = $sha->digest;
    return "{SSHA}" . encode_base64( $digest . $salt, '' );
}

# Delete IMAP account
#
# @param token
# @param uid
# @return deleted uid
sub delAccountByToken {
    return $_[0]->apiCall( $_[1], 'delAccount' );
}

sub delAccount {
    my ( $self, $req ) = @_;

    my $query = $req->jsonBodyToObj;

    return $self->sendError( $req, 'Bad content', PE_ERROR, 400 )
      unless ref $query eq 'HASH';

    if ( my $refused = $self->checkUserRequest( $req, $query ) ) {
        return $refused;
    }

    my ( $accounts, $err ) = $self->getAccounts($req);
    return $err unless $accounts;
    return $self->sendError( $req, 'No accounts', PE_ERROR, 400 )
      if scalar(@$accounts) == 0;

    my $uid = $query->{uid};

    # Only the caller's own accounts can be deleted. getAccounts() never lists
    # the caller's aggregate Outlook entry (uid=<mail>), so it stays protected
    # even when the caller knows its DN.
    return $self->sendError( $req, 'No such accounts', PE_ERROR, 400 )
      unless defined $uid
      and !ref $uid
      and grep { $_->{uid} eq $uid } @$accounts;

    my $mesg = $self->ldap->search(
        base   => $self->conf->{twakeAppLdapBranch},
        scope  => 'sub',
        filter => '(uid=' . escape_filter_value($uid) . ')',
        deref  => 'find',
    );
    if ( $mesg->code == LDAP_NO_SUCH_OBJECT ) {
        $self->userLogger->error("Account $uid already deleted");
        return $self->p->sendJSONresponse( $req, { uid => $uid } );
    }
    return $self->sendError( $req,
        "$prefix LDAP Search error " . $mesg->code . ': ' . $mesg->error,
        PE_LDAPERROR )
      if $mesg->code;
    my ($entry) = $mesg->entries;
    return $self->sendError( $req, 'No such accounts', PE_ERROR, 400 )
      unless $entry;
    my $passwordToDelete = $entry->get_value('userPassword');

    # The password also opens the Outlook account. Once the entry is deleted,
    # nothing tells which password to remove there: keep it until this is done.
    my $cleaned = $self->delOutlookPwd( $req, $passwordToDelete );
    return $self->sendError( $req,
        "$prefix unable to update the Outlook account", PE_LDAPERROR )
      unless $cleaned;

    $mesg = $self->ldap->delete(
        'uid=' . escape_dn_value($uid) . ','
          . $self->conf->{twakeAppLdapBranch} );
    return $self->sendError( $req,
        "$prefix LDAP Delete error " . $mesg->code . ': ' . $mesg->error,
        PE_LDAPERROR )
      if $mesg->code;

    # The password was not there: the request that creates the account may have
    # added it since, and have seen the account before its deletion
    return $self->sendError( $req,
        "$prefix unable to update the Outlook account", PE_LDAPERROR )
      if $cleaned eq 'absent'
      and !$self->delOutlookPwd( $req, $passwordToDelete );

    return $self->p->sendJSONresponse( $req, { uid => $uid } );
}

# INTERNAL METHODS

sub outlookDn {
    my ( $self, $req ) = @_;
    return
        'uid='
      . escape_dn_value( $req->userData->{mail} ) . ','
      . $self->conf->{twakeAppLdapBranch};
}

# Wait a random time, for the parallel requests not to collide again
sub waitBeforeRetry {
    usleep( 5000 + _randInt(45000) );
}

# Look for a password in the Outlook entry
#
# @return 1 or 0, or undef if the entry can't be read
sub hasOutlookPwd {
    my ( $self, $dn, $ldapPwd ) = @_;
    my $search = $self->ldap->search(
        base   => $dn,
        scope  => 'base',
        filter => '(objectClass=*)',
        attrs  => ['userPassword'],
    );
    return 0     if $search->code == LDAP_NO_SUCH_OBJECT;
    return undef if $search->code;
    my ($entry) = $search->entries;
    return 0 unless $entry;
    return ( grep { $_ eq $ldapPwd } $entry->get_value('userPassword') )
      ? 1
      : 0;
}

# The codes "no such attribute" and "value exists" say nothing about the
# password: with the ppolicy overlay, OpenLDAP also returns them when parallel
# changes collide on pwdChangedTime, and nothing is changed. Read the entry.
sub isPwdCollision {
    my ( $self, $mesg ) = @_;
    return ( $mesg->code == LDAP_NO_SUCH_ATTRIBUTE
          or $mesg->code == LDAP_TYPE_OR_VALUE_EXISTS );
}

# Add a password to the Outlook entry, or create this entry
#
# @return true if the password is in the entry
sub addOutlookPwd {
    my ( $self, $req, $ldapPwd, $newEntry ) = @_;
    my $dn = $self->outlookDn($req);
    my $mesg;
    for my $try ( 1 .. MAX_TRIES ) {
        $self->waitBeforeRetry if $try > 1;
        $mesg = $self->ldap->modify( $dn, add => { userPassword => $ldapPwd } );

        # First account, let's create the Outlook account
        $mesg = $self->ldap->add( $dn, attrs => $newEntry )
          if $mesg->code == LDAP_NO_SUCH_OBJECT;
        return 1 unless $mesg->code;

        if ( $self->isPwdCollision($mesg) ) {
            return 1 if $self->hasOutlookPwd( $dn, $ldapPwd );
        }

        # LDAP_ALREADY_EXISTS: a parallel request has just created the entry.
        # Another error would only be repeated, maybe after a long timeout.
        elsif ( $mesg->code != LDAP_ALREADY_EXISTS
            and $mesg->code != LDAP_BUSY )
        {
            last;
        }
    }
    $self->logger->error( "$prefix LDAP Modify error (Outlook account) "
          . $mesg->code . ': '
          . $mesg->error );
    return 0;
}

# Remove a password from the Outlook entry
#
# @return 'removed', 'absent' if it was not there, or undef on error
sub delOutlookPwd {
    my ( $self, $req, $ldapPwd ) = @_;
    unless ( defined $ldapPwd ) {
        $self->logger->error("$prefix unable to read the password to delete");
        return;
    }
    my $dn = $self->outlookDn($req);
    my $mesg;
    for my $try ( 1 .. MAX_TRIES ) {
        $self->waitBeforeRetry if $try > 1;
        $mesg =
          $self->ldap->modify( $dn, delete => { userPassword => $ldapPwd } );
        return 'removed' unless $mesg->code;
        return 'absent' if $mesg->code == LDAP_NO_SUCH_OBJECT;

        if ( $self->isPwdCollision($mesg) ) {
            my $found = $self->hasOutlookPwd( $dn, $ldapPwd );
            return 'absent' if defined $found and !$found;
        }
        elsif ( $mesg->code != LDAP_BUSY ) {
            last;
        }
    }
    $self->logger->error( "$prefix LDAP Delete error (Outlook) "
          . $mesg->code . ': '
          . $mesg->error );
    return;
}

# True if the entry of an account is still there
sub accountExists {
    my ( $self, $uid ) = @_;
    my $mesg = $self->ldap->search(
        base => 'uid='
          . escape_dn_value($uid) . ','
          . $self->conf->{twakeAppLdapBranch},
        scope  => 'base',
        filter => '(objectClass=*)',
        attrs  => ['uid'],
    );
    return ( !$mesg->code and $mesg->entries ) ? 1 : 0;
}

# Delete an account whose password was not given to the user
sub dropNewAccount {
    my ( $self, $uid ) = @_;
    my $mesg =
      $self->ldap
      ? $self->ldap->delete( 'uid='
          . escape_dn_value($uid) . ','
          . $self->conf->{twakeAppLdapBranch} )
      : undef;
    $self->logger->error( "$prefix unable to delete the refused account $uid"
          . ( $mesg ? ': ' . $mesg->error : '' ) )
      if !$mesg
      or ( $mesg->code and $mesg->code != LDAP_NO_SUCH_OBJECT );
}

# LDAP has no transaction: parallel requests may all have been under the limit
# before adding their entry. Each one counts again once its entry is written:
# the last one written sees all the others, so the limit always holds. Requests
# running at the same time may all be refused; the user then tries again.
#
# The new password is not known by anybody nor in the Outlook entry yet:
# deleting the entry is enough.
sub checkLimitAfterAdd {
    my ( $self, $req, $uid ) = @_;
    return if $req->data->{skipMaxAccounts};

    my ( $accounts, $err, $total ) = $self->getAccounts($req);
    if ($accounts) {

        # A replica may not know the new entry yet
        $total++ unless grep { $_->{uid} eq $uid } @$accounts;
        return if $total <= MAX_ACCOUNTS;
        $err =
          $self->sendError( $req, 'Too many accounts', PE_ERROR, 400 );
    }

    $self->dropNewAccount($uid);
    return $err;
}

# Checks for the requests authenticated by the session cookie. The token API
# has its own authentication: apiCall() marks its requests in $req->data. The
# arguments given by the router can't be used for that, since they come from
# the URL.
#
# @return error response, or undef if the request is accepted
sub checkUserRequest {
    my ( $self, $req, $query ) = @_;
    return if $req->data->{skipMaxAccounts};

    my $expected = $self->pageToken($req);
    my $token    = $query->{token};
    unless ($expected
        and defined $token
        and !ref $token
        and $token =~ /\A[0-9a-f]{64}\z/
        and sha256($token) eq sha256($expected) )
    {
        $self->userLogger->warn("$prefix request without a valid page token");
        return $self->sendError( $req, 'Bad token', PE_ERROR, 403 );
    }

    # An application password outlives the session: somebody acting as the
    # user must not be able to get or to revoke one.
    if ( my $attr = $self->isDelegated( $req->userData ) ) {
        $self->userLogger->warn( "$prefix change refused for "
              . ( $req->userData->{ $self->conf->{whatToTrace} } // '' )
              . ': session of another user (Impersonation, ContextSwitching)'
              . " according to the attribute $attr" );
        return $self->sendError( $req,
            'Not allowed in the session of another user',
            PE_ERROR, 403 );
    }
    return;
}

# Anti-CSRF token of the page, bound to the session. It has the lifetime of
# the session: the page can stay open and send several requests.
sub pageToken {
    my ( $self, $req ) = @_;
    my $id  = $req->userData->{_session_id};
    my $key = $self->conf->{key} // '';
    return '' unless $id;
    unless ( length $key ) {
        $self->logger->error("$prefix no key available to build a token");
        return '';
    }
    utf8::encode($key) if utf8::is_utf8($key);
    return hmac_sha256_hex( "twakeAppAccounts:$id", $key );
}

# Attributes that the administrator reads from a local directory: they do not
# come from Impersonation, even with its prefix. The other backends may give the
# session of a remote portal, impersonated there.
sub localAttributes {
    my ( $self, $session ) = @_;
    return {} if $self->conf->{impersonationRule};
    my $vars = {
        AD   => 'ldapExportedVars',
        DBI  => 'dbiExportedVars',
        Demo => 'demoExportedVars',
        LDAP => 'ldapExportedVars',
    }->{ $session->{_userDB} // '' }
      or return {};
    return { map { %{ $self->conf->{$_} || {} } } ( 'exportedVars', $vars ) };
}

# Tell whether the session is the one of another user
#
# @return name of the attribute that shows it, or undef
sub isDelegated {
    my ( $self, $session ) = @_;
    return '_twakeDelegated' if $session->{_twakeDelegated};

    # ContextSwitching keeps the id of the real session
    my $switched =
      ( $self->conf->{contextSwitchingPrefix} // 'switching' ) . '_session_id';
    return $switched if $session->{$switched};

    # Impersonation keeps the real attributes under a prefix, even if the user
    # does not impersonate anybody. "_user" may be hidden, or be the real user
    # when the impersonation is done by a remote portal (Proxy).
    my $real = $self->conf->{impersonationPrefix} // 'real_';
    my $local = $self->localAttributes($session);
    my $compared;
    foreach my $key (qw(_user uid mail)) {
        next if !defined $session->{"$real$key"} or $local->{"$real$key"};
        return "$real$key"
          if $session->{"$real$key"} ne ( $session->{$key} // '' );
        $compared = 1;
    }
    return if $compared or !length $real;

    # All of them are hidden: nothing tells whether it is another user.
    # Without Impersonation here, an attribute may have this prefix by chance:
    # only consider the ones that double another attribute.
    my ($attr) = grep {
        /^\Q$real\E(.+)/s
          and !$local->{$_}
          and ( $self->conf->{impersonationRule} or exists $session->{$1} )
    } sort keys %$session;
    return $attr;
}

# A refresh drops the attributes read by isDelegated(): replace them by one
# that is kept.
sub keepDelegation {
    my ( $self, $req ) = @_;
    my $data = $req->data->{refreshedSessionData};
    $data->{_twakeDelegated} = 1
      if ref $data eq 'HASH' and $self->isDelegated( $req->userData );
    return PE_OK;
}

# Get IMAP accounts list
sub getAccounts {
    my ( $self, $req ) = @_;
    # validateLdap() only exists since LLNG 2.19; bind() does the connection
    # check on older versions, which the plugin still supports.
    $self->validateLdap if $self->can('validateLdap');
    return ( 0,
        $self->sendError( $req, "$prefix LDAP error", PE_LDAPCONNECTFAILED ) )
      unless $self->ldap and $self->bind();

    my $mail = $req->userData->{mail}
      or return (
        0,
        $self->sendError(
            $req,         "$prefix Unable to find mail",
            PE_LDAPERROR, 500
        )
      );

    my @accounts;

    my $mesg = $self->ldap->search(
        base   => $self->conf->{twakeAppLdapBranch},
        scope  => 'sub',
        filter => '(mail=' . escape_filter_value($mail) . ')',
        deref  => 'find',
    );
    $self->logger->debug( "Look to $mail IMAP accounts into "
          . $self->conf->{twakeAppLdapBranch} );
    my $count = 0;
    return (
        0,
        $self->sendError(
            $req,
            "$prefix LDAP Search error " . $mesg->code . ': ' . $mesg->error,
            PE_LDAPERROR
        )
    ) if $mesg->code() != 0;

    $count = $mesg->count;

    foreach ( $mesg->entries ) {
        my $desc = $_->get_value('description');
        push @accounts,
          { uid => $_->get_value('uid'), $desc ? ( name => $desc ) : () }
          unless $_->get_value('uid') eq $req->userData->{uid}
          or $_->get_value('uid') eq $req->userData->{mail};
    }
    @accounts = sort { $a->{uid} cmp $b->{uid} } @accounts;

    # The limit counts every entry, including the hidden API-created ones.
    my $total = scalar @accounts;
    unless ( $req->data->{skipMaxAccounts} ) {
        @accounts = grep { !$_->{name} or $_->{name} !~ /^HIDDEN__/ } @accounts;
    }
    return ( \@accounts, undef, $total );
}

# Manage error display
sub sendError {
    my ( $self, $req, $logMsg, $errCode, $serverErrCode ) = @_;
    $errCode       ||= PE_ERROR;
    $serverErrCode ||= 500;
    return $self->p->sendError( $req, $logMsg, $serverErrCode )
      if $req->wantJSON;
    $self->logger->error("$prefix $logMsg");
    return $self->p->sendHtml(
        $req,
        'displayAppAccounts',
        params => {
            AUTH_ERROR      => $errCode,
            AUTH_ERROR_TYPE => 'warning',
            TOKEN           => $self->pageToken($req),
        }
    );
}

# Steps computing groups and macros of a user looked up without a session.
# LLNG <= 2.23 exposes Main::Run::groupsAndMacros(), which honours the
# `groupsBeforeMacros` option; that option was dropped upstream (#3482) and
# groups are now always computed first.
sub groupsAndMacros {
    my ($self) = @_;
    return $self->p->can('groupsAndMacros')
      ? $self->p->groupsAndMacros
      : qw(setGroups setMacros);
}

sub apiCall {
    my ( $self, $req, $sub ) = @_;

    # 1 - Check for authorization
    if ( my $tmp = $self->missingToken($req) ) { return $tmp }

    # Get user
    my $body = $req->jsonBodyToObj;
    return $self->p->sendError( $req, 'Empty body', 400 )
      unless ref $body eq 'HASH';
    return $self->p->sendError( $req, 'Missing user', 400 )
      unless $body->{user};
    $req->user( $body->{user} );

    # Build user
    $req->steps( [
            'getUser',              'setSessionInfo',
            $self->groupsAndMacros, 'setLocalGroups'
        ]
    );

    # LLNG 3.0 refuses an unknown choice even if Choice is not used
    $req->data->{findUserChoice} = '1_LDAP'
      if ( $self->conf->{authChoiceModules} // {} )->{'1_LDAP'};
    $self->logger->debug("$prefix API call");
    my $res = $self->p->process($req);
    if ($res) {
        my $txt =
          Lemonldap::NG::Portal::Main::Constants->can('portalConsts')
          ? Lemonldap::NG::Portal::Main::Constants::portalConsts()->{$res}
          : $res;
        $self->userLogger->error("API call: unable to resolve user: $txt");
        return $self->p->sendJSONresponse( $req,
            { error => ( $txt || $res ) }, 400 );
    }
    $req->userData( $req->sessionInfo );
    return $self->p->sendError( $req, 'User without mail', 400 )
      unless $req->userData->{mail};
    $req->data->{skipMaxAccounts} = 1;
    return $self->$sub($req);
}

sub missingToken {
    my ( $self, $req ) = @_;
    my $tokens = $self->validTokens;
    return $self->p->sendError( $req, 'Tokens not allowed', 403 )
      unless $tokens and ref $tokens eq 'HASH' and %$tokens;
    my $authorization = $req->{env}->{HTTP_AUTHORIZATION} // '';
    return $self->p->sendError( $req, 'Bad token', 403 )
      unless length $authorization and $tokens->{ sha256($authorization) };
    return;
}

1;
