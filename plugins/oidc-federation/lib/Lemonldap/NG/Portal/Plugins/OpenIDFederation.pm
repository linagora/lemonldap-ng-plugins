package Lemonldap::NG::Portal::Plugins::OpenIDFederation;

use strict;
use Mouse;
use JSON        qw(from_json to_json);
use Digest::SHA qw(sha256_hex);
use Lemonldap::NG::Portal::Main::Constants qw(
  PE_OK
  PE_ERROR
);

our $VERSION = '2.21.0';

extends qw(
  Lemonldap::NG::Portal::Lib::OIDCPlugin
  Lemonldap::NG::Common::Conf::AccessLib
);

with 'Lemonldap::NG::Portal::Lib::OpenIDFederation';

use constant hook => {
    oidcGenerateMetadata       => 'addFederationMetadata',
    getOidcRpConfig            => 'resolveRPFromFederation',
    oidcGotRegistrationRequest => 'federationRegistrationCheck',
    oidcRegisterClient         => 'federationRegisterClient',
};

# How long an RP resolved on the fly is kept, and how much longer if it can not
# be checked again because too many resolutions are running (seconds)
use constant RP_TTL   => 3600;
use constant RP_GRACE => 900;

# Last configuration given for each entity ID
has _resolvedRPs => ( is => 'rw', default => sub { {} } );

# Needed by AccessLib to read the saved configuration
has configStorage => (
    is      => 'ro',
    lazy    => 1,
    default => sub {
        $_[0]->{p}->HANDLER->localConfig->{configStorage};
    }
);

# Cached trust anchors parsed from config
has trustAnchors => (
    is      => 'rw',
    lazy    => 1,
    builder => '_buildTrustAnchors',
);

sub _buildTrustAnchors {
    my ($self) = @_;
    my $conf_anchors = $self->conf->{oidcFederationTrustAnchors} || {};
    my %anchors;

    # Config format: { entityId => { jwks => '...' } }
    for my $entity_id ( keys %$conf_anchors ) {
        my $anchor = $conf_anchors->{$entity_id};
        my $jwks;
        if ( $anchor->{jwks} && !ref( $anchor->{jwks} ) ) {
            $jwks = eval { from_json( $anchor->{jwks} ) };
            if ($@) {
                $self->logger->error(
                    "Invalid JWKS for trust anchor $entity_id: $@");
                next;
            }
        }
        else {
            $jwks = $anchor->{jwks};
        }
        $anchors{$entity_id} = { jwks => $jwks };
    }

    return \%anchors;
}

sub init {
    my ($self) = @_;
    return 0 unless $self->SUPER::init();

    # Fail at startup rather than on the first unauthenticated resolution.
    unless ( $self->conf->{oidcFederationAllowPrivateHosts} ) {
        eval {
            require Lemonldap::NG::Portal::Lib::OpenIDFederation::Agent;
            1;
        } or do {
            $self->logger->error(
                'LWPx::ParanoidAgent is required unless '
                  . 'oidcFederationAllowPrivateHosts is set' );
            return 0;
        };
    }

    # Register /.well-known/openid-federation endpoint
    $self->addUnauthRoute(
        '.well-known' => { 'openid-federation' => 'entityConfiguration' },
        ['GET']
    );
    $self->addAuthRoute(
        '.well-known' => { 'openid-federation' => 'entityConfiguration' },
        ['GET']
    );

    # Register federation fetch endpoint
    $self->addUnauthRoute(
        $self->path => { 'federation_fetch' => 'fetchEndpoint' },
        ['GET']
    );

    # Register federation list endpoint
    $self->addUnauthRoute(
        $self->path => { 'federation_list' => 'listEndpoint' },
        ['GET']
    );

    $self->logger->info("OpenID Federation plugin initialized");
    return 1;
}

### ENDPOINTS

# /.well-known/openid-federation - serves our Entity Configuration
sub entityConfiguration {
    my ( $self, $req ) = @_;

    my $entity_id = $self->_getEntityId($req);

    # Get signing key
    my $key_id =
      $self->conf->{oidcFederationSigningKey} || 'default-oidc-sig';
    my $priv_key = $self->oidc->get_private_key($key_id);
    unless ($priv_key) {
        $self->logger->error("No signing key found for federation");
        return $self->p->sendError( $req, 'server_error', 500 );
    }
    my $pub_key = $self->oidc->get_public_key($key_id);

    # Build JWKS with our federation key
    my $jwk =
      $self->buildFederationJwk( $pub_key->{public}, $pub_key->{external_id} );

    # Build OIDC provider metadata (reuse existing metadata generation)
    my $issuer          = $self->oidc->get_issuer($req);
    my $provider_metadata = $self->oidc->metadataDoc($issuer);

    # Build Entity Configuration payload
    my $now     = time();
    my $payload = {
        iss              => $entity_id,
        sub              => $entity_id,
        iat              => $now,
        exp              => $now + 86400,    # 24h validity
        jwks             => { keys => [$jwk] },
        metadata         => {
            openid_provider => $provider_metadata,
            federation_entity => {
                federation_fetch_endpoint =>
                  $issuer . '/' . $self->path . '/federation_fetch',
                federation_list_endpoint =>
                  $issuer . '/' . $self->path . '/federation_list',
            },
        },
    };

    # Add authority_hints if configured (space-separated string)
    my $authority_hints_str = $self->conf->{oidcFederationAuthorityHints} || '';
    if ($authority_hints_str) {
        my @hints = split( /\s+/, $authority_hints_str );
        $payload->{authority_hints} = \@hints if @hints;
    }

    # Sign the Entity Configuration
    my $alg = $self->conf->{oidcFederationSigningAlg} || 'RS256';
    my $jwt = $self->signEntityStatement( $payload, $priv_key->{private},
        $pub_key->{external_id}, $alg );
    unless ($jwt) {
        return $self->p->sendError( $req, 'server_error', 500 );
    }

    # Return as application/entity-statement+jwt
    return $self->_sendJWT( $req, $jwt );
}

# Federation fetch endpoint - serves Subordinate Statements about known RPs
sub fetchEndpoint {
    my ( $self, $req ) = @_;

    my $subject = $req->param('sub');
    unless ($subject) {
        return $self->p->sendError( $req, 'Missing sub parameter', 400 );
    }

    # Only the subordinates given by listEndpoint: the client_id of another RP
    # is an unknown entity
    my $rp = $self->_subordinates->{$subject};
    unless ($rp) {
        return $self->p->sendError( $req, 'Unknown entity', 404 );
    }

    my $entity_id = $self->_getEntityId($req);

    # Get signing key
    my $key_id =
      $self->conf->{oidcFederationSigningKey} || 'default-oidc-sig';
    my $priv_key = $self->oidc->get_private_key($key_id);
    my $pub_key  = $self->oidc->get_public_key($key_id);

    # Build Subordinate Statement
    my $now     = time();
    my $rp_opts = $self->oidc->rpOptions->{$rp};

    my $payload = {
        iss => $entity_id,
        sub => $subject,
        iat => $now,
        exp => $now + 86400,
        metadata => {
            openid_relying_party => {
                client_id     => $rp_opts->{oidcRPMetaDataOptionsClientID},
                redirect_uris => $self->_getRPRedirectUris($rp),
            },
        },
    };

    # Add metadata_policy if configured
    my $policy = $self->conf->{oidcFederationMetadataPolicy};
    if ($policy) {
        $payload->{metadata_policy} = $policy;
    }

    my $alg = $self->conf->{oidcFederationSigningAlg} || 'RS256';
    my $jwt = $self->signEntityStatement( $payload, $priv_key->{private},
        $pub_key->{external_id}, $alg );
    unless ($jwt) {
        return $self->p->sendError( $req, 'server_error', 500 );
    }

    return $self->_sendJWT( $req, $jwt );
}

# Federation list endpoint - lists subordinate entity IDs
sub listEndpoint {
    my ( $self, $req ) = @_;

    return $self->p->sendJSONresponse( $req,
        [ sort keys %{ $self->_subordinates } ] );
}

### HOOKS

# Add federation-related fields to OIDC discovery metadata
sub addFederationMetadata {
    my ( $self, $req, $metadata ) = @_;

    $metadata->{client_registration_types_supported} =
      [ 'automatic', 'explicit' ];

    return PE_OK;
}

# Resolve an unknown RP via federation trust chain
sub resolveRPFromFederation {
    my ( $self, $req, $client_id, $config ) = @_;

    # Only act if client_id is an entity identifier: https, no query or
    # fragment.
    return PE_OK unless $self->isSecureUrl($client_id);
    my $id = $self->_logExcerpt($client_id);

    # Without TTL, the core never asks again for a client that is not found,
    # and one failure, or a lack of free slot, would block it until the next
    # reload. Failures are cached by resolveTrustChain. The core also keeps the
    # previous answer and would give it again after a failure with a TTL.
    $config->{ttl} = 1;
    my $previous = delete $self->_resolvedRPs->{$client_id};
    delete $self->oidc->config_info->{$client_id}
      if $self->oidc->can('config_info');

    # The core searches the configured RPs by client_id only. One that declares
    # this entity ID is the decision of the administrator, with its access rule
    # and its activation: do not build a second one beside it.
    if ( my $rp = $self->_declaredRP($client_id) ) {
        $self->logger->error( "Federation: $id is declared by the RP "
              . $self->_logExcerpt($rp)
              . " under another client_id or is not active; refusing to "
              . 'resolve it' );
        return PE_OK;
    }

    $self->logger->debug(
        "Attempting federation trust chain resolution for $id");

    # Resolve the trust chain. Remote statements are untrusted input: keep a
    # last-resort barrier so a malformed one cannot turn into a 500.
    my $chain =
      eval { $self->resolveTrustChain( $client_id, $self->trustAnchors ) };
    if ($@) {
        $self->logger->error(
            "Trust chain resolution failed for $id: "
              . $self->_logExcerpt($@) );
        return PE_OK;
    }

    # Anybody can take all the slots: this must not disconnect the RPs that were
    # already accepted. A failed resolution, on the contrary, always counts.
    if ( !$chain and $self->_noSlot and $previous ) {
        if ( time < $previous->{expire} ) {
            $self->logger->notice("Keeping the previous resolution of $id");
            $self->_resolvedRPs->{$client_id} = $previous;
            $config->{confKey}                = $previous->{confKey};
            $config->{options}                = { %{ $previous->{options} } };
            $config->{ttl}                    = 10;
            return PE_OK;
        }
    }
    return PE_OK unless $chain;

    $self->logger->notice(
        "Trust chain resolved for $id (length: " . scalar(@$chain) . ")"
    );

    # Apply metadata policies to get final RP metadata
    my $rp_metadata =
      eval { $self->applyMetadataPolicy( $chain, 'openid_relying_party' ) };
    if ($@) {
        $self->logger->error(
            "Metadata policy failed for $id: " . $self->_logExcerpt($@) );
        return PE_OK;
    }
    return PE_OK unless ref $rp_metadata eq 'HASH';

    # Reject metadata of the wrong JSON type before building any option.
    for my $key (
        qw(client_id client_name id_token_signed_response_alg
        access_token_signed_response_alg token_endpoint_auth_method)
      )
    {
        next unless exists $rp_metadata->{$key};
        return PE_OK if ref $rp_metadata->{$key};
    }
    for my $key (qw(redirect_uris response_types grant_types)) {
        next unless exists $rp_metadata->{$key};
        return PE_OK unless $self->_stringArray( $rp_metadata->{$key} );
    }

    # The lazy path skips core dynamic-registration's scheme check. Refuse a
    # redirect URI whose scheme is not https (http only on loopback), so a
    # javascript:/data: URI cannot reach the redirect allowlist (GHSA-f952).
    for my $uri ( @{ $rp_metadata->{redirect_uris} || [] } ) {
        next if $self->_validRedirectScheme($uri);
        $self->logger->error(
            "Federation: refusing a redirect_uri which is not a https URL ("
              . $self->_logExcerpt($uri) . ")"
        );
        return PE_OK;
    }

    # Build a virtual RP configuration
    my $confKey = $self->_federationConfKey($client_id);

    # The RPs saved since the last reload count too. Without the database, rely
    # on the configuration in use, as the core does for the other RPs.
    if (
        my $conflict = $self->_federationRegistrationConflict(
            $client_id, $self->_knownRPs( $self->_savedConf )
        )
      )
    {
        $self->logger->error( "Federation: $id conflicts with existing RP "
              . $self->_logExcerpt($conflict)
              . '; refusing to resolve it' );
        return PE_OK;
    }

    $config->{confKey} = $confKey;
    $config->{options} = {
        oidcRPMetaDataOptionsClientID => $rp_metadata->{client_id}
          || $client_id,
        oidcRPMetaDataOptionsRedirectUris =>
          join( ' ', @{ $rp_metadata->{redirect_uris} || [] } ),
        oidcRPMetaDataOptionsIDTokenSignAlg =>
          $rp_metadata->{id_token_signed_response_alg} || 'RS256',
        oidcRPMetaDataOptionsAccessTokenSignAlg =>
          $rp_metadata->{access_token_signed_response_alg} || 'RS256',
        oidcRPMetaDataOptionsDisplayName =>
          $self->_displayName( $rp_metadata->{client_name}, $client_id ),
        oidcRPMetaDataOptionsFederationEntityId => $client_id,
    };

    # Token endpoint auth method
    if ( $rp_metadata->{token_endpoint_auth_method} ) {
        my %auth_map = (
            'client_secret_post'  => 'client_secret_post',
            'client_secret_basic' => 'client_secret_basic',
            'private_key_jwt'     => 'private_key_jwt',
            'none'                => 'none',
        );
        my $method =
          $auth_map{ $rp_metadata->{token_endpoint_auth_method} } || '';
        $config->{options}->{oidcRPMetaDataOptionsAuthMethod} = $method;

        if ( $method eq 'private_key_jwt' ) {
            my $entity_jwks = $chain->[0]->{jwks};
            $config->{options}->{oidcRPMetaDataOptionsJwks} =
              to_json($entity_jwks)
              if ref $entity_jwks eq 'HASH';
        }
    }

    # Grant types
    if ( $rp_metadata->{grant_types} ) {
        my %grants = map { $_ => 1 } @{ $rp_metadata->{grant_types} };
        $config->{options}->{oidcRPMetaDataOptionsAllowOffline} =
          $grants{'refresh_token'} ? 1 : 0;
    }

    # Never beyond the statements it comes from. An "exp" just passed is still
    # accepted, and the core would take 0 for "no limit".
    my $now = time;
    my ($expire) = sort { $a <=> $b } $now + RP_TTL + RP_GRACE,
      grep { $_ } map { $_->{exp} } @$chain;
    my $left = int( $expire - $now );
    $config->{ttl} = $left > RP_TTL ? RP_TTL : $left > 1 ? $left : 1;
    $self->_resolvedRPs->{$client_id} = {
        confKey => $confKey,
        options => { %{ $config->{options} } },
        expire  => $expire,
    };
    $self->_trimCache( $self->_resolvedRPs );

    return PE_OK;
}

# Check if incoming registration request comes from a federated entity
sub federationRegistrationCheck {
    my ( $self, $req, $client_metadata ) = @_;

    # Look for a trust_chain in the registration request
    my $trust_chain_jwt = $client_metadata->{trust_chain};
    return PE_OK unless $trust_chain_jwt;

    $self->logger->debug("Registration request with trust_chain detected");

    # Federated clients must authenticate with the entity key. Ignoring a
    # different request value would make the response inconsistent with the
    # saved configuration.
    my $requested_auth = $client_metadata->{token_endpoint_auth_method} || '';
    unless ( $requested_auth eq 'private_key_jwt' ) {
        $self->logger->error(
            'Federation registration must request private_key_jwt');
        return PE_ERROR;
    }

    # Validate the trust chain
    my $entity_id = $client_metadata->{client_id}
      || $client_metadata->{entity_id};
    unless ($entity_id) {
        $self->logger->warn(
            'Federation registration without client_id or entity_id');
        return PE_ERROR;
    }
    my $id = $self->_logExcerpt($entity_id);

    my $chain =
      eval { $self->resolveTrustChain( $entity_id, $self->trustAnchors ) };
    if ($@) {
        $self->logger->error(
            "Federation registration trust chain failed for $id: "
              . $self->_logExcerpt($@) );
        return PE_ERROR;
    }
    unless ($chain) {
        $self->logger->warn(
            "Federation registration denied: no valid trust chain for $id"
        );
        return PE_ERROR;
    }

    my $rp_metadata =
      eval { $self->applyMetadataPolicy( $chain, 'openid_relying_party' ) };
    if ( $@ or !$self->_validFederationMetadata($rp_metadata) ) {
        $self->logger->error(
            "Federation registration metadata for $id is not usable"
              . ( $@ ? ": " . $self->_logExcerpt($@) : '' ) );
        return PE_ERROR;
    }

    # The core refuses them in the request only (#3892), and these values are
    # saved too: they would be expanded when the configuration is loaded.
    if (
        $self->_hasPlaceholders(
            [ $entity_id, $rp_metadata, $chain->[0]->{jwks} ]
        )
      )
    {
        $self->logger->error(
            "Federation registration for $id holds a configuration placeholder"
        );
        return PE_ERROR;
    }

    if ( my $conflict = $self->_federationRegistrationConflict($entity_id) ) {
        $self->logger->error(
"Federation registration for $id conflicts with existing RP $conflict"
        );
        return PE_ERROR;
    }

    # The core validates and echoes the request metadata: replace it with the
    # policy-applied chain values so the response and the saved RP agree.
    $client_metadata->{redirect_uris} =
      $rp_metadata->{redirect_uris};
    $client_metadata->{client_name} =
      $self->_displayName( $rp_metadata->{client_name}, $entity_id );
    $client_metadata->{id_token_signed_response_alg} =
         $rp_metadata->{id_token_signed_response_alg}
      || 'RS256';
    $client_metadata->{jwks_uri} = $rp_metadata->{jwks_uri}
      if defined $rp_metadata->{jwks_uri}
      && !ref $rp_metadata->{jwks_uri};

    $self->logger->notice(
        "Federation registration approved for $id");
    $req->data->{federationChain}       = $chain;
    $req->data->{federationEntityId}    = $entity_id;
    $req->data->{federationRpMetadata}  = $rp_metadata;

    # Let the core perform the registration; federationRegisterClient builds
    # the RP options from the chain metadata.
    return PE_OK;
}

# Build a federated RP from the trust chain metadata only. The request body
# is never used for options: a valid chain only proves the entity exists, not
# that the caller controls it. Federated clients must authenticate with the
# entity key, so no client secret is issued.
sub federationRegisterClient {
    my ( $self, $req, $newRp, $client_metadata ) = @_;

    my $chain = $req->data->{federationChain};
    return PE_OK unless $chain;
    my $entity_id = $req->data->{federationEntityId};
    return PE_ERROR unless $entity_id;
    my $id = $self->_logExcerpt($entity_id);

    my $rp_metadata = $req->data->{federationRpMetadata};
    return PE_ERROR unless $self->_validFederationMetadata($rp_metadata);

    my $entity_jwks = $chain->[0]->{jwks};
    unless ( ref $entity_jwks eq 'HASH'
        && ref $entity_jwks->{keys} eq 'ARRAY'
        && @{ $entity_jwks->{keys} } )
    {
        $self->logger->error(
            "Federation registration for $id has no usable jwks");
        return PE_ERROR;
    }

    # The core has just read the configuration that it will save. It refuses to
    # save it if another one is stored in between, so this one is the same.
    my $conf = $self->_savedConf;
    unless ($conf) {
        $self->logger->error(
            "Federation registration for $id: unable to read the configuration"
        );
        return PE_ERROR;
    }
    my $rps = $self->_knownRPs($conf);

    if ( my $conflict =
        $self->_federationRegistrationConflict( $entity_id, $rps ) )
    {
        $self->logger->error(
"Federation registration for $id conflicts with existing RP $conflict"
        );
        return PE_ERROR;
    }

    # Only reuse an entry created by federated registration. Merge onto it so
    # admin tweaks (rule, consent, ...) survive a re-registration.
    my $existing = $self->_federatedRP( $entity_id, $rps );
    my $confKey  = $existing || $self->_federationConfKey($entity_id);
    my $previous = ( $conf->{oidcRPMetaDataOptions} || {} )->{$confKey};

    # The administrator may have given another client_id
    my $client_id = ( $previous || {} )->{oidcRPMetaDataOptionsClientID} // '';

    # The core gives it in its answer as it is saved
    if ( $self->_hasPlaceholders( [$client_id] ) ) {
        $self->logger->error(
                "Federation registration for $id refused: the client_id of RP "
              . $self->_logExcerpt($confKey)
              . ' is a placeholder, which the answer would reveal; write its '
              . 'value instead' );
        return PE_ERROR;
    }

    my %options = (
        %{ $previous || {} },
        oidcRPMetaDataOptionsClientID => length $client_id
        ? $client_id
        : $entity_id,
        oidcRPMetaDataOptionsRedirectUris =>
          join( ' ', @{ $rp_metadata->{redirect_uris} || [] } ),
        oidcRPMetaDataOptionsIDTokenSignAlg =>
          $rp_metadata->{id_token_signed_response_alg} || 'RS256',
        oidcRPMetaDataOptionsAccessTokenSignAlg =>
          $rp_metadata->{access_token_signed_response_alg} || 'RS256',
        oidcRPMetaDataOptionsDisplayName =>
          $self->_displayName( $rp_metadata->{client_name}, $entity_id ),
        oidcRPMetaDataOptionsFederationEntityId => $entity_id,
        oidcRPMetaDataOptionsAuthMethod => 'private_key_jwt',
        oidcRPMetaDataOptionsJwks       => to_json($entity_jwks),
    );
    if ( $rp_metadata->{grant_types} ) {
        my %grants = map { $_ => 1 } @{ $rp_metadata->{grant_types} };
        $options{oidcRPMetaDataOptionsAllowOffline} =
          $grants{'refresh_token'} ? 1 : 0;
    }

    # A federated client must never receive a secret.
    delete $options{oidcRPMetaDataOptionsClientSecret};
    delete $options{oidcRPMetaDataOptionsPublic};

    $newRp->{confKey} = $confKey;
    $newRp->{options} = \%options;

    # Take them from the saved configuration: the ones of the core at runtime
    # are compiled, and miss when the RP is not loaded.
    if ($previous) {
        my %from = (
            attributes  => 'oidcRPMetaDataExportedVars',
            macros      => 'oidcRPMetaDataMacros',
            scopeRules  => 'oidcRPMetaDataScopeRules',
            extraClaims => 'oidcRPMetaDataOptionsExtraClaims',
        );
        $newRp->{$_} = ( $conf->{ $from{$_} } || {} )->{$confKey} || {}
          for keys %from;
    }

    return PE_OK;
}

### INTERNAL METHODS

sub _getEntityId {
    my ( $self, $req ) = @_;
    return $self->conf->{oidcFederationEntityId}
      || $self->oidc->get_issuer($req);
}

# Federated registration only accepts clients that authenticate with the
# entity keys. The request body is ignored for these fields.
sub _validFederationMetadata {
    my ( $self, $rp_metadata ) = @_;
    return 0 unless ref $rp_metadata eq 'HASH';
    return 0
      unless ( $rp_metadata->{token_endpoint_auth_method} || '' ) eq
      'private_key_jwt';

    for my $key (
        qw(client_id client_name id_token_signed_response_alg
        access_token_signed_response_alg)
      )
    {
        return 0 if exists $rp_metadata->{$key} && ref $rp_metadata->{$key};
    }
    return 0
      unless exists $rp_metadata->{redirect_uris}
      && $self->_stringArray( $rp_metadata->{redirect_uris} )
      && @{ $rp_metadata->{redirect_uris} }
      && !grep { !$self->_isUriText($_) } @{ $rp_metadata->{redirect_uris} };

    for my $key (qw(response_types grant_types)) {
        return 0
          if exists $rp_metadata->{$key}
          && !$self->_stringArray( $rp_metadata->{$key} );
    }
    return 1;
}

# The configuration as it is stored, and as the core reads it to register a
# client: up to date, with the RPs that are not loaded.
sub _savedConf {
    my ($self) = @_;
    my $conf =
      eval { $self->confAcc->getConf( { raw => 1, noCache => 1 } ) };
    return ref $conf ? $conf : undef;
}

# Every known RP, loaded or not: the core only loads a valid and active one, so
# its runtime list alone does not tell which ones exist. The sources are kept
# apart, since one RP may differ between them: the saved configuration is up to
# date, the one in use may have RPs that are only in lemonldap-ng.ini.
# @param conf saved configuration, if it can be read
# @return ArrayRef of { confKey => options }
sub _knownRPs {
    my ( $self, $conf ) = @_;
    my $saved = ( $conf || {} )->{oidcRPMetaDataOptions} || {};
    return [
        { map { $_ => $self->_expandedIds( $saved->{$_} ) } keys %$saved },
        $self->conf->{oidcRPMetaDataOptions} || {},
        $self->oidc->rpOptions               || {},
    ];
}

# The options of a saved RP that tell whether it is the one of an entity, with
# the values of their placeholders. "unknown" is set if this process can not
# tell which entity it is.
sub _expandedIds {
    my ( $self, $opts ) = @_;
    return {} unless ref $opts eq 'HASH';
    my %ids;
    for my $name (
        qw(oidcRPMetaDataOptionsClientID oidcRPMetaDataOptionsActivation
        oidcRPMetaDataOptionsFederationEntityId)
      )
    {
        next unless exists $opts->{$name};
        $ids{$name} = $opts->{$name};
        next unless $self->_hasPlaceholders( [ $ids{$name} ] );

        # One by one: the core may keep an unknown one as it is, or remove it
        my $re = $self->_placeholderRe;
        my $known = 1;
        for my $placeholder ( $ids{$name} =~ /($re.*?%)/g ) {
            my $value = $self->_expand($placeholder) // '';
            $known = 0 if $value eq '' or $value eq $placeholder;
        }
        $ids{$name} = $known ? $self->_expand( $ids{$name} ) : 0;
        $ids{unknown} = 1 unless $known or $name =~ /Activation/;
    }
    return \%ids;
}

sub _expand {
    my ( $self, $value ) = @_;
    my $data = { value => $value };
    eval { $self->confAcc->replacePlaceholders($data); 1 } or return;
    return $data->{value};
}

# RP of the configuration in use, active or not, that declares this entity ID
sub _declaredRP {
    my ( $self, $entity_id ) = @_;
    my $rps = $self->conf->{oidcRPMetaDataOptions} || {};
    for my $rp ( sort keys %$rps ) {
        return $rp if $self->_usesEntityId( $rps->{$rp}, $entity_id );
    }
    return;
}

sub _usesEntityId {
    my ( $self, $opts, $entity_id ) = @_;
    return 0 unless ref $opts eq 'HASH';
    return scalar grep { ( $opts->{$_} // '' ) eq $entity_id }
      qw(oidcRPMetaDataOptionsClientID oidcRPMetaDataOptionsFederationEntityId);
}

# Only the fixed key used by federated registration identifies an entry this
# plugin may rewrite. An admin can also set
# oidcRPMetaDataOptionsFederationEntityId on a hand-configured RP (listEndpoint
# uses it), so that option alone is not proof of ownership.
sub _federatedRP {
    my ( $self, $entity_id, $rps ) = @_;
    $rps ||= $self->_knownRPs( $self->_savedConf );
    my $name = 'oidcRPMetaDataOptionsFederationEntityId';

    # Accept both the injective key and the legacy lossy one, so entries
    # registered before the key became injective keep being recognised
    # (GHSA-55pg).
    for my $key ( $self->_federationConfKey($entity_id),
        $self->_legacyFederationConfKey($entity_id) )
    {
        my @opts = grep { ref $_ eq 'HASH' } map { $_->{$key} } @$rps;
        return $key
          if @opts and !grep { ( $_->{$name} // '' ) ne $entity_id } @opts;
    }
    return;
}

# Return the RP that already uses this entity ID without being a federated
# entry for it, or a federated entry that the administrator has deactivated.
# Registering would overwrite an admin configuration.
sub _federationRegistrationConflict {
    my ( $self, $entity_id, $rps ) = @_;
    unless ($rps) {
        my $conf = $self->_savedConf
          or return '(unknown: unable to read the configuration)';
        $rps = $self->_knownRPs($conf);
    }
    my $key = $self->_federationConfKey($entity_id);

    # The federated entry we would reuse is never a conflict with itself. It
    # may sit under the legacy key (registered before the key became
    # injective), so skip whatever _federatedRP recognises, not just the new
    # key — otherwise an existing federated RP could no longer re-register
    # (GHSA-55pg).
    my $owned = $self->_federatedRP( $entity_id, $rps ) // '';

    for my $source (@$rps) {
        for my $rp ( sort keys %$source ) {
            my $opts = $source->{$rp};
            next unless ref $opts eq 'HASH';

            # It may be this entity
            return "$rp (active or not: its client_id or federation entity ID "
              . 'has a placeholder which is unset or empty in this process; '
              . 'define it, or correct or delete this RP)'
              if $opts->{unknown};

            if ( $rp eq $owned ) {

                # Same test as in the core
                return "$rp (deactivated)"
                  unless $opts->{oidcRPMetaDataOptionsActivation} // 1;
            }
            elsif ( $rp eq $key or $self->_usesEntityId( $opts, $entity_id ) ) {
                return $rp;
            }
        }
    }

    return;
}

sub _federationConfKey {
    my ( $self, $entity_id ) = @_;

    # The sanitising substitution is not injective (".", "/", ":", "%" and
    # every non-ASCII byte all map to "_"), so distinct entity IDs could share
    # a key and one federation member could overwrite another RP's runtime
    # configuration. Append a hash of the raw entity ID to make the key
    # injective (GHSA-55pg). The suffix keeps 128 bits of SHA-256: 64 bits
    # (16 hex) fell to a birthday search, which could force two entity IDs to
    # share a key and let one overwrite the other's entry on registration.
    my $key = $self->_legacyFederationConfKey($entity_id);
    $key .= '-' . substr( sha256_hex($entity_id), 0, 32 );
    return $key;
}

# The pre-GHSA-55pg key: kept so existing registrations still resolve.
sub _legacyFederationConfKey {
    my ( $self, $entity_id ) = @_;
    ( my $key = 'federation-' . $entity_id ) =~ s/[^a-zA-Z0-9_-]/_/g;
    return $key;
}

# The options hold the redirect URIs joined with spaces, and the core splits
# them on any whitespace: one URI must stay one URI. A URI is printable ASCII
# without space (RFC 3986).
sub _isUriText {
    my ( $self, $uri ) = @_;
    return ( defined $uri and !ref $uri and $uri =~ /\A[\x21-\x7E]+\z/ )
      ? 1
      : 0;
}

# A federated redirect URI must be https, or http on loopback for native apps.
sub _validRedirectScheme {
    my ( $self, $uri ) = @_;
    return 0 unless $self->_isUriText($uri);
    return 1 if $uri =~ m{^https://}i;
    return 1
      if $uri =~
      m{^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|\z)}i;
    return 0;
}

# The name is chosen by the RP, and some versions of the portal insert it as
# HTML in the consent pages. Remove markup, and what is not visible: control
# characters or changes of direction could hide the real name.
sub _displayName {
    my ( $self, @names ) = @_;
    for my $name (@names) {
        next unless defined $name and !ref $name;
        ( my $text = $name ) =~ s/[<>&"`\\\p{C}\p{Z}]+/ /g;
        $text =~ s/\A +//;
        $text = substr( $text, 0, 128 );
        $text =~ s/ +\z//;
        return $text if length $text;
    }
    return 'Federated RP';
}

# Same as hasPlaceholders of the configuration, which LLNG < 2.24 has not
sub _hasPlaceholders {
    my ( $self, $data ) = @_;
    my $re = $self->_placeholderRe;
    return to_json($data) =~ $re ? 1 : 0;
}

# Beginning of a placeholder: %SERVERENV:, or a prefix of
# configPlaceHolderModules
sub _placeholderRe {
    my ($self)  = @_;
    my $modules = eval { $self->confAcc->{configPlaceHolderModules} } // '';
    my $names   = join '|', 'SERVERENV', $modules =~ /(\w+)\s*=\s*[\w:]+/g;
    return qr/%(?:$names):/;
}

# Entity ID => RP, for the active RPs of the configuration that have one. An RP
# resolved through its own trust chain is subordinate to somebody else.
sub _subordinates {
    my ($self) = @_;
    my $rps    = $self->oidc->rpOptions || {};
    my $conf   = $self->conf->{oidcRPMetaDataOptions} || {};
    my %found;
    for my $rp ( sort keys %$rps ) {
        next unless $conf->{$rp};
        my $id = $rps->{$rp}->{oidcRPMetaDataOptionsFederationEntityId};
        $found{$id} //= $rp if defined $id and length $id;
    }
    return \%found;
}

# A metadata claim that must hold a list of non-empty strings.
sub _stringArray {
    my ( $self, $value ) = @_;
    return 0 unless ref $value eq 'ARRAY';
    return 0 if grep { !defined $_ || ref $_ || !length $_ } @$value;
    return 1;
}

sub _getRPRedirectUris {
    my ( $self, $rp ) = @_;
    my $uris =
      $self->conf->{oidcRPMetaDataOptions}->{$rp}
      ->{oidcRPMetaDataOptionsRedirectUris} || '';
    return [ split( /\s+/, $uris ) ];
}

sub _sendJWT {
    my ( $self, $req, $jwt ) = @_;
    return [
        200,
        [
            'Content-Type'   => 'application/entity-statement+jwt',
            'Content-Length' => length($jwt),
            $req->spliceHdrs,
        ],
        [$jwt]
    ];
}

1;
