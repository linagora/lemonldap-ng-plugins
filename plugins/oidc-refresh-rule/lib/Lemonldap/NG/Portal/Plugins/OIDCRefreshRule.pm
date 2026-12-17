package Lemonldap::NG::Portal::Plugins::OIDCRefreshRule;

# Re-evaluate the RP access rule (oidcRPMetaDataOptionsRule) when a refresh
# token is used.
#
# LLNG core checks the rule when tokens are first issued (authorization,
# password, client credentials...), not when a refresh token
# is used. Without this plugin a user who lost access to an RP keeps getting
# access tokens from a refresh token: until the end of the SSO session for an
# online token, until the token expires (maybe months) for an offline one.
#
# Both hooks are called by core once the refresh session has been read (and,
# with oidcRPMetaDataOptionsRefreshTokenRotation, already replaced by a new
# one), before the access token is built.

use strict;
use Mouse;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK PE_SENDRESPONSE);

our $VERSION = '2.23.0';

extends 'Lemonldap::NG::Portal::Lib::OIDCPlugin';

# Stored grant types that are named differently in the rules
our %GRANT_NAME = (
    'urn:openid:params:grant-type:ciba'               => 'ciba',
    'urn:ietf:params:oauth:grant-type:token-exchange' => 'tokenexchange',
);

use constant hook => {
    oidcGotOnlineRefresh  => 'checkOnlineRefresh',
    oidcGotOfflineRefresh => 'checkOfflineRefresh',
};

# Online refresh token: the user attributes are those of the SSO session
sub checkOnlineRefresh {
    my ( $self, $req, $rp, $refreshInfo, $sessionInfo ) = @_;
    return $self->_check( $req, $rp, $refreshInfo, $sessionInfo );
}

# Offline refresh token: core has just read the attributes again from the
# user database, they are in $req->sessionInfo
sub checkOfflineRefresh {
    my ( $self, $req, $rp, $refreshInfo ) = @_;

    # Use the attributes just read again from the user database
    return $self->_check( $req, $rp, $refreshInfo, $req->sessionInfo || {} );
}

sub _check {
    my ( $self, $req, $rp, $refreshInfo, $attrs ) = @_;

    return PE_OK
      unless $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsRefreshRule};
    my $rule = $self->oidc->rpRules->{$rp} or return PE_OK;

    # Same call as the authorization endpoint. The grant type is the one
    # stored on the refresh session, i.e. the grant the token was issued for.
    # Hybrid and native SSO tokens are stored as "authorizationcode": they
    # can not be told apart from a code flow.
    my $grant = $refreshInfo->{grant_type};
    $grant = $GRANT_NAME{$grant} // $grant if defined $grant;

    # A rule that fails at runtime refuses the refresh like a false one
    my $allowed =
      eval { $rule->( $req, { %$attrs, _oidc_grant_type => $grant } ) };
    $self->logger->error("OIDCRefreshRule: rule of $rp failed: $@") if $@;
    return PE_OK                                                    if $allowed;

    my $user = $attrs->{ $self->conf->{whatToTrace} }
      // $refreshInfo->{_whatToTrace} // '';
    $self->auditLog(
        $req,
        code    => 'ISSUER_OIDC_REFRESH_RULE_REJECTED',
        rp      => $rp,
        message => "User $user is no longer allowed to access $rp, "
          . "refresh token refused",
        user => $user,
    );
    $self->_revoke($refreshInfo);

    $req->response( $self->oidc->sendOIDCError( $req, 'invalid_grant', 400 ) );
    return PE_SENDRESPONSE;
}

# Remove the refresh session the hook was called with. With rotation, core
# has already removed the presented token and replaced it: the session to
# remove is this new one. Its id is in its data ("_session_id", the clear id
# even with hashedSessionStore), and getRefreshToken() hashes it as needed.
sub _revoke {
    my ( $self, $refreshInfo ) = @_;
    my $id = $refreshInfo->{_session_id};
    unless ($id) {
        $self->logger->error('OIDCRefreshRule: refresh session id not found');
        return 0;
    }
    my $session = $self->oidc->getRefreshToken($id);
    unless ($session) {
        $self->logger->error(
            'OIDCRefreshRule: refresh session to remove not found');
        return 0;
    }
    unless ( $session->remove ) {
        $self->logger->error( 'OIDCRefreshRule: unable to remove '
              . 'refresh session: '
              . ( $session->error // '' ) );
        return 0;
    }
    return 1;
}

1;
