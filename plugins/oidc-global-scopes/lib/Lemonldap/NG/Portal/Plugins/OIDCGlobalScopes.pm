package Lemonldap::NG::Portal::Plugins::OIDCGlobalScopes;

# OIDC Global Scopes plugin
#
# Allows defining extra claims on existing scopes or new scopes with
# associated claims at the global OIDC service level, applying to all
# relying parties.
#
# Configuration:
#   oidcServiceGlobalExtraScopes (keyTextContainer):
#     key   = scope name (existing like "profile" or new like "corporate")
#     value = space-separated list of claim names
#
#   oidcServiceGlobalClaimMapping (keyTextContainer, optional):
#     key   = claim name
#     value = session attribute (optionally ";type;array")
#
# Globally-defined scopes and their claims are also advertised in the OIDC
# discovery document (scopes_supported / claims_supported).
#
# Claim resolution order per claim:
#   1. per-RP oidcRPMetaDataExportedVars (wins if declared)
#   2. oidcServiceGlobalClaimMapping     (fallback)
#   3. identity: claim name == session attribute name
#
# Examples:
#   profile   => department employee_id
#   corporate => department manager office_location

use strict;
use Mouse;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

our $VERSION = '0.1.13';

extends 'Lemonldap::NG::Portal::Main::Plugin';

has oidc => (
    is      => 'ro',
    lazy    => 1,
    default => sub {
        $_[0]
          ->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
    }
);

# Parsed global scopes configuration: { scope => [claim1, claim2, ...] }
has globalScopes => (
    is      => 'ro',
    lazy    => 1,
    default => sub {
        my $self = shift;
        my $conf = $self->conf->{oidcServiceGlobalExtraScopes} || {};
        my %parsed;
        foreach my $scope ( keys %$conf ) {
            my @claims = grep { length } split( /\s+/, $conf->{$scope} );
            $parsed{$scope} = \@claims if @claims;
        }
        return \%parsed;
    }
);

# Fallback mapping for claims not declared in an RP's Exported Attributes.
# { claim => "sessionAttr" } or { claim => "sessionAttr;type;array" }
has globalClaimMapping => (
    is      => 'ro',
    lazy    => 1,
    default => sub {
        my $self = shift;
        my $conf = $self->conf->{oidcServiceGlobalClaimMapping} || {};
        return { map { $_ => $conf->{$_} } grep { length $conf->{$_} }
              keys %$conf };
    }
);

use constant hook => {
    oidcResolveScope             => 'resolveGlobalScopes',
    oidcGenerateUserInfoResponse => 'addGlobalScopeClaims',
    oidcGenerateMetadata         => 'advertiseGlobalScopes',
};

sub init {
    my ($self) = @_;
    unless ( $self->conf->{issuerDBOpenIDConnectActivation} ) {
        $self->logger->error(
            'OIDC issuer not enabled, OIDCGlobalScopes disabled');
        return 0;
    }
    my $count = scalar keys %{ $self->globalScopes };
    $self->logger->info(
        "OIDCGlobalScopes: $count global scope(s) configured");
    foreach my $scope ( sort keys %{ $self->globalScopes } ) {
        $self->logger->debug( "OIDCGlobalScopes: scope '$scope' => "
              . join( ' ', @{ $self->globalScopes->{$scope} } ) );
    }
    return 1;
}

# Hook: oidcResolveScope
# Ensure globally-defined scopes are preserved even when
# oidcServiceAllowOnlyDeclaredScopes is enabled
sub resolveGlobalScopes {
    my ( $self, $req, $scope_values, $rp ) = @_;

    # The request parameter is not authoritative: with PAR or a signed
    # request object, the resolved request decides the scope. A flow with no
    # authorization request (ID-JAG) records its bounded scope first.
    my $oidc_request = $req->data->{_oidc_request};
    my $requested =
         $req->data->{_oidc_effective_scope}
      // ( ref $oidc_request eq 'HASH' ? $oidc_request->{scope} : undef )
      // $req->param('scope')
      // '';
    my %requested = map { $_ => 1 } grep { length } split /\s+/, $requested;
    my %granted = map { $_ => 1 } @$scope_values;

    # A scope with a per-RP rule was already decided by the core: it is in
    # @$scope_values when granted and must stay out when refused.
    my $rules = $self->oidc->rpScopeRules->{$rp} || {};

    foreach my $scope ( keys %{ $self->globalScopes } ) {

        # Only re-add scopes that were actually requested by the RP
        # but got filtered out by oidcServiceAllowOnlyDeclaredScopes.
        # Split on whitespace so scope names containing non-word
        # characters (e.g. "api:read") match correctly.
        if ( $requested{$scope} && !$granted{$scope} && !$rules->{$scope} ) {
            push @$scope_values, $scope;
            $self->logger->debug(
                "OIDCGlobalScopes: re-added global scope '$scope' for RP $rp");
        }
    }

    return PE_OK;
}

# Hook: oidcGenerateUserInfoResponse
# Add claims defined in global scopes to the userinfo response (fires for
# the /oauth2/userinfo endpoint AND when the ID-token embeds user claims,
# since _generateIDToken calls buildUserInfoResponseFromData).
sub addGlobalScopeClaims {
    my ( $self, $req, $userinfo_response, $rp, $data ) = @_;

    my $scope = $data->{_scope} || '';
    my %granted_scopes = map { $_ => 1 } split( /\s+/, $scope );

    foreach my $scope_name ( keys %{ $self->globalScopes } ) {
        next unless $granted_scopes{$scope_name};

        $self->logger->debug(
            "OIDCGlobalScopes: processing global claims for scope '$scope_name' (RP $rp)"
        );

        foreach my $claim ( @{ $self->globalScopes->{$scope_name} } ) {

            # Skip if the claim was already set (by core or per-RP config)
            next if exists $userinfo_response->{$claim};

            my $rpAttrs = $self->oidc->rpAttributes->{$rp};
            if (   defined $rpAttrs
                && defined $rpAttrs->{$claim}
                && length $rpAttrs->{$claim} )
            {
                # The RP already exports this claim: let the core format it.
                $self->oidc->_addAttributeToResponse( $req, $data,
                    $userinfo_response, $rp, $claim );
            }
            else {
                # The RP does not export this claim. To reuse the core's
                # _formatValue / COMPLEX_CLAIM / rpMacros pipeline we must put
                # the mapping in rpAttributes->{$rp}, but that map is built at
                # config load and lives for the whole worker: writing into it
                # permanently makes the core release the claim to that RP on
                # every later request and every user, including those a per-RP
                # scope rule refuses (GHSA-pj8g). Inject it only for the
                # duration of this one call.
                # Lookup order: global mapping > identity.
                my $mapping = $self->globalClaimMapping->{$claim} // $claim;
                $rpAttrs = $self->oidc->rpAttributes->{$rp} ||= {};
                {
                    local $rpAttrs->{$claim} = $mapping;
                    $self->logger->debug(
                        "OIDCGlobalScopes: per-request fallback mapping "
                          . "$claim => $mapping for RP $rp" );
                    $self->oidc->_addAttributeToResponse( $req, $data,
                        $userinfo_response, $rp, $claim );
                }
            }
        }
    }

    return PE_OK;
}

# Hook: oidcGenerateMetadata
# Advertise globally-defined scopes -- and the claims they carry -- in
# /.well-known/openid-configuration. The core builds scopes_supported and
# claims_supported from a hardcoded list, so without this an RP has no way
# to discover a scope declared only in oidcServiceGlobalExtraScopes.
sub advertiseGlobalScopes {
    my ( $self, $req, $metadata ) = @_;

    my $scopes = $self->globalScopes;
    return PE_OK unless %$scopes;

    my %claims;
    foreach my $scope ( keys %$scopes ) {
        $claims{$_} = 1 for @{ $scopes->{$scope} };
    }

    $metadata->{scopes_supported} =
      _append( $metadata->{scopes_supported}, sort keys %$scopes );
    $metadata->{claims_supported} =
      _append( $metadata->{claims_supported}, sort keys %claims );

    $self->logger->debug( 'OIDCGlobalScopes: advertised scopes_supported = '
          . join( ' ', @{ $metadata->{scopes_supported} } ) );

    return PE_OK;
}

# Append values to a metadata list, keeping the core order and skipping
# entries already advertised.
sub _append {
    my ( $list, @add ) = @_;
    my @res  = @{ $list || [] };
    my %seen = map { $_ => 1 } @res;
    foreach my $v (@add) {
        push @res, $v unless $seen{$v}++;
    }
    return \@res;
}

1;
