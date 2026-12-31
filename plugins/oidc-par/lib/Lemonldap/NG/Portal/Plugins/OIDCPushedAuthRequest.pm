# RFC 9126 - OAuth 2.0 Pushed Authorization Requests (PAR)
#
# This plugin provides a PAR endpoint that allows clients to push
# authorization request parameters directly to the authorization server
# and receive a request_uri in return. The client then uses this
# request_uri in the authorization request instead of sending all parameters.
package Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequest;

use strict;
use Mouse;
use Digest::SHA qw(sha256_hex);
use JSON;
use Lemonldap::NG::Common::Session;
use Lemonldap::NG::Portal::Main::Constants qw(
  PE_OK
  PE_ERROR
  PE_SENDRESPONSE
);

our $VERSION = '2.23.0';

extends 'Lemonldap::NG::Portal::Lib::OIDCPlugin';

use constant hook => {
    oidcGotRequest                    => 'resolvePushedRequest',
    oidcGenerateCode                  => 'consumePushedRequest',
    oidcGenerateAuthorizationResponse => 'consumePushedRequest',
    oidcGenerateMetadata              => 'addParEndpoint',
};

use constant sessionKind => 'OIDCI';

# RFC 9126 section 2.2: prefix of the request_uri issued by the PAR endpoint
use constant REQUEST_URI_PREFIX => 'urn:ietf:params:oauth:request_uri:';

sub init {
    my ($self) = @_;

    return unless $self->SUPER::init;

    # Get the PAR URI from configuration
    my $parUri = $self->conf->{oidcServiceMetaDataPushedAuthURI};
    unless ($parUri) {
        $self->logger->error('PAR URI not configured');
        return 0;
    }

    $self->oidc->can('addRouteFromConf')->(
        $self, 'Unauth', oidcServiceMetaDataPushedAuthURI => 'pushAuthRequest',
    );
    return 1;
}

# Hook: oidcGenerateMetadata
# Add pushed_authorization_request_endpoint to OIDC discovery document
sub addParEndpoint {
    my ( $self, $req, $metadata ) = @_;
    my $issuer = $metadata->{issuer};
    my $path   = $self->path . '/';
    $path = '/' . $path unless $issuer =~ /\/$/;
    $metadata->{pushed_authorization_request_endpoint} =
      $issuer . $path . $self->conf->{oidcServiceMetaDataPushedAuthURI};
    return PE_OK;
}

# Handle POST /oauth2/par
# RFC 9126 Section 2: Pushed Authorization Request Endpoint
sub pushAuthRequest {
    my ( $self, $req ) = @_;

    $self->logger->debug("PAR request received");

    my ( $rp, $auth_method ) =
      $self->oidc->checkEndPointAuthenticationCredentials($req);

    unless ($rp) {
        $self->logger->error("PAR: Client authentication failed");
        return $self->_parError( $req, 'invalid_client',
            'Client authentication failed' );
    }

    $self->logger->debug("PAR: Client authenticated as $rp");

    # Check if PAR is enabled for this RP
    my $parMode = $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsPAR}
      // '';
    unless ( $parMode =~ /^(?:allow|requir)ed$/ ) {
        $self->logger->error("PAR: PAR is not enabled for $rp");
        return $self->_parError( $req, 'invalid_request',
            'PAR is not enabled for this client' );
    }

    # Step 2: Get and validate request parameters. All of them are kept, except
    # the client authentication: once pushed, the authorization endpoint cannot
    # get a forgotten one from the browser.
    my %params;
    my $sent = $req->parameters;
    my %seen;
    for my $param ( grep { !$seen{$_}++ } $sent->keys ) {
        next
          if $param =~ /^_/
          or $param =~ /^client_(?:secret|assertion|assertion_type)$/;

        # A parameter without value is treated as omitted (RFC 6749 section 3.1)
        my @values = grep { defined $_ and length $_ } $sent->get_all($param);
        next unless @values;

        # RFC 8707 section 2: only "resource" may be repeated
        if ( $param eq 'resource' ) {
            $params{$param} = \@values;
            next;
        }
        if ( @values > 1 ) {
            $self->logger->error("PAR: duplicated parameter from $rp");
            return $self->_parError( $req, 'invalid_request',
                'Duplicated parameter' );
        }
        $params{$param} = $values[0];
    }

    # RFC 9126 section 2.1
    if ( $params{request_uri} ) {
        $self->logger->error("PAR: request_uri pushed by $rp");
        return $self->_parError( $req, 'invalid_request',
            'request_uri cannot be pushed' );
    }

    # Verify client_id matches authenticated client
    my $client_id =
      $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsClientID};
    if ( $params{client_id} && $params{client_id} ne $client_id ) {
        $self->logger->error(
            'PAR: client_id mismatch (param: '
              . $self->_logExcerpt( $params{client_id} )
              . ", auth: $client_id)" );
        return $self->_parError( $req, 'invalid_request',
            'client_id does not match authenticated client' );
    }
    $params{client_id} = $client_id;

    # RFC 9126 Section 2.1: redirect_uri is required
    unless ( $params{redirect_uri} ) {
        $self->logger->error("PAR: redirect_uri is required");
        return $self->_parError( $req, 'invalid_request',
            'redirect_uri is required' );
    }

    # RFC 9126 Section 2.1: response_type is required
    unless ( $params{response_type} ) {
        $self->logger->error("PAR: response_type is required");
        return $self->_parError( $req, 'invalid_request',
            'response_type is required' );
    }

    # Step 3: Validate redirect_uri
    if (
        !$self->oidc->_validateRedirectUri(
            $req, $rp, $params{redirect_uri}, "par"
        )
      )
    {
        $self->logger->error(
            'PAR: redirect_uri '
              . $self->_logExcerpt( $params{redirect_uri} )
              . " not allowed for $rp" );
        return $self->_parError( $req, 'invalid_request',
            'redirect_uri is not allowed' );
    }

    # Step 4: Store the PAR session
    my $ttl = $self->conf->{oidcServicePushedAuthExpiration} || 60;

    my $parSession = $self->oidc->getOpenIDConnectSession(
        undef,
        "pushed_auth_request",
        ttl  => $ttl,
        info => {
            _rp       => $rp,
            client_id => $client_id,
            params    => \%params,
        }
    );

    unless ($parSession) {
        $self->logger->error("PAR: Failed to create session");
        return $self->_parError( $req, 'server_error',
            'Failed to create PAR session' );
    }

    my $session_id = $parSession->id;
    $self->logger->debug("PAR: Created session $session_id with TTL $ttl");

# Step 5: Return the request_uri
# RFC 9126 Section 2.2: The request_uri MUST use the urn:ietf:params:oauth:request_uri scheme
    my $request_uri = "urn:ietf:params:oauth:request_uri:$session_id";

    my $response = {
        request_uri => $request_uri,
        expires_in  => $ttl,
    };

    $self->logger->debug("PAR: Returning request_uri=$request_uri");

    return $self->p->sendJSONresponse( $req, $response, code => 201 );
}

# Hook: oidcGotRequest
# Resolve PAR request_uri before processing the authorization request
sub resolvePushedRequest {
    my ( $self, $req, $oidc_request ) = @_;

    my $request_uri = $oidc_request->{request_uri} // '';
    my $prefix      = REQUEST_URI_PREFIX;
    my ($session_id) = $request_uri =~ /\A\Q$prefix\E(.*)\z/s;

    # When PAR is required for this RP, any other request_uri is refused, even
    # a registered one: nothing was pushed.
    if ( !defined $session_id and my $client_id = $oidc_request->{client_id} ) {
        if ( my $rp = $self->oidc->getRP($client_id) ) {
            my $parMode =
              $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsPAR} // '';
            if ( $parMode eq 'required' ) {
                $self->logger->error(
                    "PAR is required for $rp but no pushed request provided");
                return PE_ERROR;
            }
        }
    }

    # Not a PAR request_uri, let the normal flow handle it
    return PE_OK unless defined $session_id;

    # Load the PAR session. $session_id is written in the logs: refuse anything
    # but the identifiers of our sessions.
    $session_id = '' unless $session_id =~ /\A[\w-]+\z/a;
    $self->logger->debug("PAR: Resolving request_uri for session $session_id");
    my $parSession =
      length $session_id
      ? $self->oidc->getOpenIDConnectSession( $session_id,
        "pushed_auth_request" )
      : undef;

    unless ( $parSession and ref $parSession->data->{params} eq 'HASH' ) {
        $self->logger->error("PAR: Session $session_id not found or expired");
        return PE_ERROR;
    }

# RFC 9126 Section 3: client_id must match between PAR and authorization request
    my $par_client_id = $parSession->data->{client_id};
    if (   $oidc_request->{client_id}
        && $oidc_request->{client_id} ne $par_client_id )
    {
        $self->logger->error(
            'PAR: client_id mismatch (request: '
              . $self->_logExcerpt( $oidc_request->{client_id} )
              . ", PAR: $par_client_id)" );
        return PE_ERROR;
    }

    # The core filled $oidc_request from the front channel first. Drop all of
    # it, request_uri included: once a request_uri is resolved, only the pushed
    # parameters may be used (RFC 9126 section 4). The keys starting with "_"
    # are set by the plugins.
    delete $oidc_request->{$_} for grep { !/^_/ } keys %$oidc_request;
    my $pushed = $parSession->data->{params};
    $oidc_request->{$_} = $pushed->{$_} for keys %$pushed;
    $self->logger->debug(
        "PAR: " . keys(%$pushed) . " parameters set from PAR session" );

    # Marks a resolved pushed request: plugins must not fall back to the
    # front-channel parameters any more.
    $oidc_request->{_parResolved} = 1;

    # The session must survive a consent round-trip: the form posts the
    # request_uri again, and a PAR session consumed here would fail before
    # the code is issued. It is removed once the authorization is complete.
    # Not kept in $oidc_request, where the core copies the claims of a request
    # object.
    $req->data->{_parSessionId} = $session_id;

    # oidc-jar may have run before us and skipped the PAR URN. Run its checks
    # now on the request we resolved, so JAR validation does not depend on
    # the plugin order. Its own hook is a no-op afterwards.
    if ( my $jar = $self->p->loadedModules
        ->{'Lemonldap::NG::Portal::Plugins::OIDCJar'} )
    {
        my $h = $jar->processJarRequest( $req, $oidc_request );
        return $h unless $h == PE_OK;
    }

    # Same for oidc-jarm: its own hook may have skipped the PAR URN. Process
    # the resolved request, including any request object it carries.
    if ( my $jarm = $self->p->loadedModules
        ->{'Lemonldap::NG::Portal::Plugins::OIDCJarm'} )
    {
        if ( $jarm->can('processJarmRequest') ) {
            my $h = $jarm->processJarmRequest( $req, $oidc_request );
            return $h unless $h == PE_OK;
        }
        else {
            $self->logger->warn(
'oidc-par: oidc-jarm is too old to re-evaluate response_mode');
        }
    }

    # oidc-rar may have run before us on the front channel. Reprocess the
    # resolved request; with no pushed authorization_details it clears the
    # browser value and returns PE_OK.
    if ( my $rar = $self->p->loadedModules
        ->{'Lemonldap::NG::Portal::Plugins::OIDCRichAuthRequest'} )
    {
        my $h = $rar->parseAuthorizationDetails( $req, $oidc_request );
        return $h unless $h == PE_OK;
    }

    # Same for oidc-resource-indicators
    if ( my $ri = $self->p->loadedModules
        ->{'Lemonldap::NG::Portal::Plugins::OIDCResourceIndicators'} )
    {
        my $h = $ri->captureResourceParam( $req, $oidc_request );
        return $h unless $h == PE_OK;
    }

    # Same for oidc-grant-management: with no pushed action, this drops the
    # context built from the front-channel value.
    if ( my $gm = $self->p->loadedModules
        ->{'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'} )
    {
        my $h = $gm->parseGrantManagementParam( $req, $oidc_request );
        return $h unless $h == PE_OK;
    }

    # The user refuses the consent: this is an answer too, but the core has no
    # hook for it.
    return $self->consumePushedRequest($req)
      if $self->_consentRefused($req);

    return PE_OK;
}

# Remove the pushed request once an authorization response is produced.
# RFC 9126 section 2.2 makes request_uri single-use; doing it here keeps the
# consent round-trip possible (the same user agent may repeat the request).
sub consumePushedRequest {
    my ( $self, $req ) = @_;

    my $session_id = delete $req->data->{_parSessionId}
      or return PE_OK;

    my $session =
      $self->oidc->getOpenIDConnectSession( $session_id,
        "pushed_auth_request" );

    # This request resolved the session a moment ago. If it is missing now,
    # another request consumed it. Two simultaneous requests may both still
    # see it: the record, created once, tells which one may answer.
    my $ttl = ( $self->conf->{oidcServicePushedAuthExpiration} || 60 ) + 60;
    unless (
        $session
        and $self->_createOnce(
            sha256_hex("par-used:$session_id"),
            {
                _type  => 'par_used',
                _utime => time + $ttl - ( $self->conf->{timeout} || 72000 ),
            },
            $ttl
        )
      )
    {
        $self->logger->error(
            "PAR: pushed request $session_id already consumed");
        return PE_ERROR;
    }
    $session->remove;
    $self->logger->debug("PAR: Session $session_id consumed");
    return PE_OK;
}

# True if the user pressed "Refuse" on the consent form. LLNG 2.23 replaces the
# parameter by 1 or -1 once checked, later versions keep the result apart.
sub _consentRefused {
    my ( $self, $req ) = @_;
    my $confirmed =
        $self->p->can('userConfirmed')
      ? $self->p->userConfirmed($req)
      : $req->param('confirm');
    return ( $confirmed // '' ) eq '-1';
}

# Create a session under a fixed id. True for a single caller, false if the
# record exists.
sub _createOnce {
    my ( $self, $id, $info, $ttl ) = @_;
    my %opts   = $self->oidc->_storeOpts;
    my $module = $opts{storageModule};
    my %args   = (
        %opts,
        hashStore => 0,
        kind      => $self->oidc->sessionKind,
    );

    # Stores without an exclusive creation overwrite the record. This read also
    # loads the storage module.
    return 0
      unless Lemonldap::NG::Common::Session->new( { %args, id => $id } )->error;

    # The Redis store is one of them, but Redis can do it
    if ( $module->can('_getRedis') ) {
        my $created = eval {
            $module->_getRedis( { %{ $opts{storageModuleOptions} || {} } } )
              ->set(
                $id,
                to_json( {
                        %$info,
                        _session_id   => $id,
                        _session_kind => $self->oidc->sessionKind,
                    }
                ),
                'EX', int($ttl) + 1, 'NX'
              );
        };
        $self->logger->error("Unable to write in Redis: $@") if $@;
        return $created ? 1 : 0;
    }

    # File, SQL (primary key) and LDAP fail if the id exists. `setId` only
    # creates, whereas `id` with `force` would update a record created meanwhile.
    my $session = Lemonldap::NG::Common::Session->new( {
            %args,
            storageModuleOptions =>
              { %{ $opts{storageModuleOptions} || {} }, setId => $id },
            info => $info,
        }
    );
    return $session->error ? 0 : 1;
}

# Helper: Return PAR error response
# RFC 9126 Section 2.3: Error Response
sub _parError {
    my ( $self, $req, $error, $description ) = @_;

    my $response = {
        error => $error,
        ( $description ? ( error_description => $description ) : () ),
    };

    # RFC 9126: PAR errors return 400 Bad Request (or 401 for invalid_client)
    my $code = $error eq 'invalid_client' ? 401 : 400;

    return $self->p->sendJSONresponse( $req, $response, code => $code );
}

# Text of a request in a log line: short, and on a single line
sub _logExcerpt {
    my ( $self, $text ) = @_;
    $text = substr( $text // '', 0, 200 );
    $text =~ s/[^\x20-\x7E]/?/g;
    return $text;
}

1;
