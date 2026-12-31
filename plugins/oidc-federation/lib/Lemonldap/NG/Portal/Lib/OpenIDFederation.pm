package Lemonldap::NG::Portal::Lib::OpenIDFederation;

use strict;
use Mouse::Role;
use Crypt::JWT qw(encode_jwt decode_jwt);
use Fcntl      qw(:DEFAULT :flock);
use File::Spec;
use JSON       qw(from_json to_json);
use MIME::Base64 qw(decode_base64url);
use URI;
use Lemonldap::NG::Common::UserAgent;

our $VERSION = '2.21.0';

requires qw(conf logger p);

# Hard limits for one resolution: a malicious chain can branch at every
# level, so bound both the number of hints explored and the total fetches.
use constant MAX_AUTHORITY_HINTS => 5;
use constant MAX_FETCHES         => 20;
use constant MAX_RESPONSE_SIZE   => 512 * 1024;

# How many resolutions may run at the same time on this host
use constant DEFAULT_MAX_RESOLUTIONS => 2;

# Metadata policy operators of OpenID Federation 1.0
use constant POLICY_OPERATORS =>
  qw(value add default one_of subset_of superset_of essential);

has _chainCache => ( is => 'rw', default => sub { {} } );

# True when the last call to resolveTrustChain was refused for lack of a slot:
# nothing is known then about the entity
has _noSlot => ( is => 'rw', default => 0 );

has ua => (
    is      => 'rw',
    lazy    => 1,
    builder => sub {
        my ($self) = @_;
        my $timeout = $self->conf->{oidcFederationFetchTimeout} || 5;

        # Federation resolution is triggered by unauthenticated callers: do
        # not let them reach loopback, private or link-local addresses.
        if ( $self->conf->{oidcFederationAllowPrivateHosts} ) {
            my $ua = Lemonldap::NG::Common::UserAgent->new( $self->_lwpConf );
            $ua->env_proxy();
            $ua->timeout($timeout);
            $ua->max_size(MAX_RESPONSE_SIZE);
            return $self->_refuseTransferCodings($ua);
        }

        require Lemonldap::NG::Portal::Lib::OpenIDFederation::Agent;
        my %args = (
            timeout  => $timeout,
            max_size => MAX_RESPONSE_SIZE,
            agent    => "LemonLDAP-NG/$Lemonldap::NG::Portal::Main::VERSION ",
            ssl_opts => $self->_sslOpts,
        );
        my $ua =
          Lemonldap::NG::Portal::Lib::OpenIDFederation::Agent->new(%args);
        return $self->_refuseTransferCodings($ua);
    }
);

# TLS options from lwpSslOpts. The environment (PERL_LWP_SSL_VERIFY_HOSTNAME,
# HTTPS_CA_*) must not turn the verification off. LWP writes these defaults
# into the hash it is given, which is the configuration itself for the agents
# of the core: when they are set, a 0 may not be the administrator's.
sub _sslOpts {
    my ( $self, $default ) = @_;
    my $conf = $self->{conf}->{lwpSslOpts} || $default;
    my %opts = ref $conf eq 'HASH' ? %$conf : ();
    $opts{verify_hostname} = 1
      if !defined $opts{verify_hostname}
      or grep { exists $ENV{$_} }
      qw(PERL_LWP_SSL_VERIFY_HOSTNAME HTTPS_CA_FILE HTTPS_CA_DIR);
    return \%opts;
}

# Configuration to give to Lemonldap::NG::Common::UserAgent, which writes in
# lwpOpts and lwpSslOpts. These are shared with the agents of the core: give
# copies. As there, ssl_opts in lwpOpts is used without lwpSslOpts.
sub _lwpConf {
    my ($self) = @_;
    my $conf = $self->{conf} || {};
    my %opts = %{ $conf->{lwpOpts} || {} };
    foreach ( values %opts ) {
        $_ = ref $_ eq 'HASH' ? {%$_} : ref $_ eq 'ARRAY' ? [@$_] : $_;
    }
    return { %$conf, lwpOpts => \%opts, lwpSslOpts => $self->_sslOpts( $opts{ssl_opts} ) };
}

# Net::HTTP decodes a gzip transfer coding itself, buffering the whole body
# outside max_size. Refuse any transfer coding but chunked before the body is
# read; LWP moves the header to Client-Transfer-Encoding. LWPx::ParanoidAgent
# always advertises "TE: gzip", whatever send_te says: only this check counts.
sub _refuseTransferCodings {
    my ( $self, $ua ) = @_;
    $ua->add_handler(
        response_header => sub {
            my ($resp) = @_;
            my $te = lc( $resp->header('Client-Transfer-Encoding') // '' );
            $te =~ s/\s+//g;
            die "unsupported Transfer-Encoding: $te\n"
              if length $te and $te !~ /\A(?:chunked,?)+\z/;
        }
    );
    return $ua;
}

# Build and sign an Entity Statement JWT
# @param payload HashRef of claims
# @param private_key PEM private key
# @param key_id optional kid
# @param alg signing algorithm (default RS256)
# @return signed JWT string
sub signEntityStatement {
    my ( $self, $payload, $private_key, $key_id, $alg ) = @_;
    $alg //= 'RS256';

    my $extra_headers = { typ => 'entity-statement+jwt' };
    $extra_headers->{kid} = $key_id if $key_id;

    my $jwt = eval {
        encode_jwt(
            payload       => to_json($payload),
            alg           => $alg,
            key           => \$private_key,
            extra_headers => $extra_headers,
        );
    };
    if ($@) {
        $self->logger->error("Failed to sign Entity Statement: $@");
        return;
    }
    return $jwt;
}

# Build JWKS from a PEM public key
# @param public_key PEM public key or certificate
# @param key_id optional kid
# @param key_type 'RSA' or 'EC' (auto-detected if undef)
# @return HashRef JWK
sub buildFederationJwk {
    my ( $self, $public_key, $key_id, $key_type ) = @_;

    $key_type //= $self->_detectKeyType($public_key);
    my $jwk;

    if ( $key_type eq 'EC' ) {
        require Crypt::PK::ECC;
        my $pk = Crypt::PK::ECC->new();
        $pk->import_key( \$public_key );
        $jwk = $pk->export_key_jwk( 'public', 1 );
    }
    else {
        require Crypt::PK::RSA;
        my $pk = Crypt::PK::RSA->new();
        $pk->import_key( \$public_key );
        $jwk = $pk->export_key_jwk( 'public', 1 );
    }

    $jwk->{kid} = $key_id if $key_id;
    $jwk->{use} = 'sig';
    return $jwk;
}

# An OpenID Federation entity identifier is an https URL without query or
# fragment (OpenID Federation 1.0 §1.2). Fetch endpoints follow the same rule.
sub isSecureUrl {
    my ( $self, $url ) = @_;
    return 0 unless defined $url && !ref $url && length $url;

    # A URL is printable ASCII without space (RFC 3986). URI would silently
    # encode or drop anything else.
    return 0 if $url =~ /[^\x21-\x7E]/;
    my $uri = eval { URI->new($url) };
    return 0 unless $uri;
    return 0 unless defined $uri->scheme && lc( $uri->scheme ) eq 'https';
    return 0 unless defined $uri->host && length $uri->host;
    return 0 if defined $uri->userinfo;
    return 0 if defined $uri->query;
    return 0 if defined $uri->fragment;
    return 1;
}

# Text of a remote server in a log line: short, and on a single line
sub _logExcerpt {
    my ( $self, $text ) = @_;
    $text = substr( $text // '', 0, 200 );
    $text =~ s/[^\x20-\x7E]/?/g;
    return $text;
}

sub _fetchJwt {
    my ( $self, $url, $what, $budget ) = @_;
    $what ||= 'statement';

    my $timeout = $self->conf->{oidcFederationFetchTimeout} || 5;
    if ( ref $budget eq 'HASH' && $budget->{deadline} ) {
        my $remaining = $budget->{deadline} - time;
        return if $remaining <= 0;
        $timeout = $remaining if $remaining < $timeout;
    }

    my $from = $self->_logExcerpt($url);
    $self->logger->debug("Fetching $what from $from");
    my $ua = $self->ua;
    $ua->timeout($timeout);

    my $response = $ua->get( $url, 'Accept-Encoding' => 'identity' );
    if ( $response->header('Client-Aborted') || $response->header('X-Died') ) {
        $self->logger->error(
            "Failed to fetch $what from $from: response aborted");
        return;
    }
    unless ( $response->is_success ) {
        $self->logger->error(
            "Failed to fetch $what from $from: "
              . $self->_logExcerpt( $response->status_line ) );
        return;
    }

    # max_size only bounds the raw body: never decode it, a statement is a
    # small ASCII document that needs no compression.
    my $ce = $response->header('Content-Encoding') // '';
    if ( length $ce and lc($ce) ne 'identity' ) {
        $self->logger->error(
            "Failed to fetch $what from $from: unexpected Content-Encoding "
              . $self->_logExcerpt($ce) );
        return;
    }
    my $body = $response->content // '';
    if ( length($body) > MAX_RESPONSE_SIZE ) {
        $self->logger->error(
            "Failed to fetch $what from $from: response too large");
        return;
    }
    return $body;
}

# Keep a cache bounded without letting new entries flush it.
# @param $cache HashRef of { expire => time, ... }
sub _trimCache {
    my ( $self, $cache ) = @_;
    my $drop = keys(%$cache) - 1000;
    return if $drop <= 0;
    my @oldest =
      sort { $cache->{$a}{expire} <=> $cache->{$b}{expire} } keys %$cache;
    delete @$cache{ @oldest[ 0 .. $drop - 1 ] };
    return;
}

# Private directory for the lock files, shared by the processes of the portal
sub _lockDir {
    my ($self) = @_;
    my $opts = $self->conf->{localSessionStorageOptions};
    my $root = ref $opts eq 'HASH' ? $opts->{cache_root} : undef;
    $root = File::Spec->tmpdir
      unless defined $root and length $root and -d $root and -w _;
    my $dir = File::Spec->catdir( $root, "oidc-federation-$>" );
    mkdir $dir, 0700;

    # In a shared directory, another user may have created it
    my @stat = lstat $dir;
    return unless @stat and -d _ and $stat[4] == $> and !( $stat[2] & 022 );
    return $dir;
}

# A resolution keeps its process busy with requests chosen by an anonymous
# caller, and the portal only has a few processes: bound how many are used at
# the same time, whatever the number of callers. The kernel releases the lock
# when the file is closed, even if the process dies.
# @return a file handle to keep during the resolution, or undef
sub _resolutionSlot {
    my ($self) = @_;
    my $max = $self->conf->{oidcFederationMaxResolutions} // '';
    $max = DEFAULT_MAX_RESOLUTIONS unless $max =~ /\A0*[1-9][0-9]*\z/;

    my $dir = $self->_lockDir;
    unless ($dir) {
        $self->logger->error( 'Trust chain resolution refused: no private '
              . 'directory for the locks, check localSessionStorageOptions' );
        return;
    }
    for my $i ( 1 .. $max ) {
        my $file = File::Spec->catfile( $dir, "resolution-$i.lock" );
        unless ( sysopen my $fh, $file, O_RDWR | O_CREAT | O_NOFOLLOW, 0600 ) {
            $self->logger->error("Unable to open $file: $!");
        }
        elsif ( flock $fh, LOCK_EX | LOCK_NB ) {
            return $fh;
        }
    }
    $self->_noSlot(1);
    $self->logger->warn(
        'Trust chain resolution refused: too many resolutions are running');
    return;
}

sub _fetchEntityConfigurationJwt {
    my ( $self, $entity_id, $budget ) = @_;
    return unless $self->isSecureUrl($entity_id);

    my $url = $entity_id;
    $url =~ s|/+$||;
    $url .= '/.well-known/openid-federation';
    return $self->_fetchJwt( $url, 'Entity Configuration', $budget );
}

# Fetch and decode an Entity Configuration from a remote entity
# @param entity_id the entity identifier (URL)
# @param jwks optional JWKS to verify it (required for a trust anchor)
# @return HashRef decoded payload, or undef on failure
sub fetchEntityConfiguration {
    my ( $self, $entity_id, $jwks, $budget ) = @_;
    my $jwt = $self->_fetchEntityConfigurationJwt( $entity_id, $budget );
    return unless defined $jwt;
    return $self->_decodeEntityStatement( $jwt, $jwks );
}

# Fetch a Subordinate Statement from a superior's fetch endpoint
# @param fetch_endpoint the superior's federation_fetch_endpoint URL
# @param subject the subordinate entity ID
# @param superior_jwks ArrayRef of JWK hashes for signature verification
# @return HashRef decoded payload, or undef on failure
sub fetchSubordinateStatement {
    my ( $self, $fetch_endpoint, $subject, $superior_jwks, $budget ) = @_;

    return unless $self->isSecureUrl($fetch_endpoint);
    return unless $self->isSecureUrl($subject);
    return unless ref $superior_jwks eq 'ARRAY' && @$superior_jwks;

    # The subject is an entity identifier chosen by the client: encode it,
    # never concatenate it as a raw query value.
    my $uri = URI->new($fetch_endpoint);
    $uri->query_form( sub => $subject );
    my $jwt =
      $self->_fetchJwt( $uri->as_string, 'Subordinate Statement', $budget );
    return unless defined $jwt;
    return $self->_decodeEntityStatement( $jwt, $superior_jwks );
}

# Return the configured JWKS of a trust anchor, or undef when it has none.
sub _anchorJwks {
    my ( $self, $trust_anchors, $entity_id ) = @_;
    return unless ref $trust_anchors eq 'HASH';
    my $anchor = $trust_anchors->{$entity_id};
    return unless ref $anchor eq 'HASH';
    my $jwks = $anchor->{jwks};
    return unless ref $jwks eq 'HASH' && ref $jwks->{keys} eq 'ARRAY';
    my @keys = grep { ref $_ eq 'HASH' } @{ $jwks->{keys} };
    return unless @keys;
    return \@keys;
}

# Check the linkage and lifetime of an Entity Statement.
sub _statementValid {
    my ( $self, $statement, $expected_iss, $expected_sub ) = @_;

    return 0 unless ref $statement eq 'HASH';

    for my $check ( [ iss => $expected_iss ], [ sub => $expected_sub ] ) {
        my ( $claim, $expected ) = @$check;
        next unless defined $expected;
        return 0
          unless defined $statement->{$claim}
          && !ref $statement->{$claim}
          && $statement->{$claim} eq $expected;
    }

    my $now  = time;
    my $skew = 30;

    my $exp = $statement->{exp};
    return 0
      unless defined $exp
      && !ref $exp
      && $exp =~ /\A-?[0-9]+(?:\.[0-9]+)?\z/
      && $exp + $skew > $now;

    if ( defined $statement->{iat} ) {
        my $iat = $statement->{iat};
        return 0
          if ref $iat
          || $iat !~ /\A-?[0-9]+(?:\.[0-9]+)?\z/
          || $iat - $skew > $now;
    }

    # Both claims list what the reader must understand or else refuse the
    # statement. This plugin knows no additional claim, and only the standard
    # policy operators.
    return 0 if exists $statement->{crit};
    if ( exists $statement->{metadata_policy_crit} ) {
        my $crit = $statement->{metadata_policy_crit};
        return 0 unless ref $crit eq 'ARRAY';
        my %known = map { $_ => 1 } POLICY_OPERATORS;
        return 0 if grep { !defined $_ or ref $_ or !$known{$_} } @$crit;
    }

    return 1;
}

# Check the constraints that a Subordinate Statement sets on the entities below
# its issuer (OpenID Federation 1.0, "Constraints"). allowed_entity_types is
# applied with the metadata.
# @param statement decoded Subordinate Statement
# @param path entity IDs from the leaf to the subject of the statement
sub _constraintsRespected {
    my ( $self, $statement, $path ) = @_;
    return 1 unless exists $statement->{constraints};
    my $constraints = $statement->{constraints};
    return 0 unless ref $constraints eq 'HASH';

    # Number of intermediates between the issuer and the leaf
    if ( exists $constraints->{max_path_length} ) {
        my $max = $constraints->{max_path_length};
        return 0 unless defined $max and !ref $max and $max =~ /\A[0-9]+\z/;
        return 0 if @$path - 1 > $max;
    }

    if ( exists $constraints->{naming_constraints} ) {
        my $naming = $constraints->{naming_constraints};
        return 0 unless ref $naming eq 'HASH';
        my %names;
        for my $list (qw(permitted excluded)) {
            next unless exists $naming->{$list};
            $names{$list} = $naming->{$list};
            return 0 unless ref $names{$list} eq 'ARRAY';
            return 0
              if grep { !defined $_ or ref $_ or !length $_ }
              @{ $names{$list} };
        }
        for my $id (@$path) {
            return 0 if grep { $self->_hostMatches( $id, $_ ) }
              @{ $names{excluded} || [] };
            return 0
              if $names{permitted}
              and !grep { $self->_hostMatches( $id, $_ ) }
              @{ $names{permitted} };
        }
    }

    if ( exists $constraints->{allowed_entity_types} ) {
        my $types = $constraints->{allowed_entity_types};
        return 0 unless ref $types eq 'ARRAY';
        return 0 if grep { !defined $_ or ref $_ } @$types;
    }
    return 1;
}

# RFC 5280, 4.2.1.10, for URIs: a name is a host, or, with a leading dot, any
# host below this domain but not the domain itself.
sub _hostMatches {
    my ( $self, $entity_id, $name ) = @_;
    my $host = lc URI->new($entity_id)->host;
    $name = lc $name;
    s/\.\z// for $host, $name;
    return $host eq $name unless $name =~ /\A\./;
    return length $host > length $name
      && substr( $host, -length $name ) eq $name;
}

# Resolve a trust chain from a leaf entity to a trust anchor
# @param entity_id the leaf entity ID
# @param trust_anchors HashRef { entity_id => { jwks => ... } }
# @param max_depth maximum chain length (default 10)
# @return ArrayRef of Entity Statement payloads (leaf to anchor), or undef
sub resolveTrustChain {
    my ( $self, $entity_id, $trust_anchors, $max_depth ) = @_;
    $self->_noSlot(0);

    my $ttl = $self->conf->{oidcFederationCacheTTL} // 60;
    if ( $ttl > 0 ) {
        # The key is the entity ID only: both callers use the same trust
        # anchors and depth, and a configuration reload replaces the plugin.
        my $cached = $self->_chainCache->{$entity_id};
        return $cached->{chain} if $cached && time < $cached->{expire};
    }

    # Nothing to look for: do not send any request
    return unless ref $trust_anchors eq 'HASH' and %$trust_anchors;
    return unless $self->isSecureUrl($entity_id);

    # Not cached: the next attempt may find a free slot
    my $slot = $self->_resolutionSlot or return;
    my $chain;
    my $done = eval {
        $chain =
          $self->_resolveTrustChain( $entity_id, $trust_anchors, $max_depth );
        1;
    };
    my $error = $@;

    # Closing the file is not enough if a child process has inherited it
    flock $slot, LOCK_UN;
    close $slot;
    die $error unless $done;

    if ( $ttl > 0 ) {
        my $expire = time + $ttl;
        if ( ref $chain eq 'ARRAY' ) {
            for my $statement (@$chain) {
                next unless ref $statement eq 'HASH';
                my $exp = $statement->{exp};
                next unless defined $exp && !ref $exp;
                $expire = $exp if $exp < $expire;
            }
        }
        my $cache = $self->_chainCache;
        $cache->{$entity_id} = { expire => $expire, chain => $chain };

        $self->_trimCache($cache);
    }

    return $chain;
}

# Consume the fetch budget of one resolution.
sub _consumeBudget {
    my ( $self, $budget, $count ) = @_;
    return 0 unless ref $budget eq 'HASH';
    return 0 if $budget->{deadline} && time >= $budget->{deadline};
    $budget->{left} -= $count;
    return $budget->{left} >= 0;
}

# Authority hints to explore: valid https URLs only, capped per level.
sub _candidateHints {
    my ( $self, $hints ) = @_;
    return unless ref $hints eq 'ARRAY';
    my @valid = grep { $self->isSecureUrl($_) } @$hints;
    @valid = @valid[ 0 .. MAX_AUTHORITY_HINTS - 1 ]
      if @valid > MAX_AUTHORITY_HINTS;
    return @valid;
}

sub _resolveTrustChain {
    my ( $self, $entity_id, $trust_anchors, $max_depth ) = @_;
    $max_depth //= 10;

    return unless $self->isSecureUrl($entity_id);

    my $resolution_timeout = $self->conf->{oidcFederationResolutionTimeout};
    $resolution_timeout = 15
      unless $resolution_timeout && $resolution_timeout > 0;
    my $budget = {
        left     => MAX_FETCHES,
        deadline => time + $resolution_timeout,
    };
    return unless $self->_consumeBudget( $budget, 1 );

    my $is_anchor =
      ref $trust_anchors eq 'HASH' && exists $trust_anchors->{$entity_id};
    my $anchor_jwks = $self->_anchorJwks( $trust_anchors, $entity_id );
    return if $is_anchor && !$anchor_jwks;

    # Step 1: fetch the leaf's Entity Configuration
    my $leaf_jwt = $self->_fetchEntityConfigurationJwt( $entity_id, $budget );
    return unless defined $leaf_jwt;
    my $leaf_config = $self->_decodeEntityStatement( $leaf_jwt, $anchor_jwks );
    unless ( $leaf_config
        && $self->_statementValid( $leaf_config, $entity_id, $entity_id ) )
    {
        $self->logger->error(
            "Trust chain resolution failed: invalid Entity Configuration for "
              . $self->_logExcerpt($entity_id) );
        return;
    }

    # A trust anchor is its own chain.
    return [$leaf_config] if $is_anchor;

    my $authority_hints = $leaf_config->{authority_hints};
    unless ( $authority_hints
        && ref($authority_hints) eq 'ARRAY'
        && @$authority_hints )
    {
        $self->logger->error(
            "Trust chain resolution failed: "
              . $self->_logExcerpt($entity_id)
              . " has no authority_hints" );
        return;
    }

    # Step 2: walk up authority_hints
    for my $superior_id ( $self->_candidateHints($authority_hints) ) {
        my $chain = $self->_walkTrustChain(
            $entity_id,    $leaf_jwt, $superior_id,
            $trust_anchors, $max_depth - 1, $budget, [$entity_id]
        );
        return $chain if $chain;
    }

    $self->logger->error(
        "Trust chain resolution failed: no path to a trust anchor from "
          . $self->_logExcerpt($entity_id)
    );
    return;
}

# @param path entity IDs from the leaf to the subject, included
sub _walkTrustChain {
    my ( $self, $subject_id, $subject_jwt, $superior_id, $trust_anchors,
        $depth, $budget, $path )
      = @_;

    return if $depth <= 0;
    return if grep { $_ eq $superior_id } @$path;    # loop
    return unless $self->isSecureUrl($superior_id);
    my $subject  = $self->_logExcerpt($subject_id);
    my $superior = $self->_logExcerpt($superior_id);
    return unless $self->_consumeBudget( $budget, 2 );

    my $is_anchor =
      ref $trust_anchors eq 'HASH' && exists $trust_anchors->{$superior_id};
    my $anchor_jwks = $self->_anchorJwks( $trust_anchors, $superior_id );
    return if $is_anchor && !$anchor_jwks;

    # Fetch and verify the superior's Entity Configuration. A trust anchor is
    # verified with the keys already configured, not with its self-published
    # JWKS.
    my $superior_jwt =
      $self->_fetchEntityConfigurationJwt( $superior_id, $budget );
    return unless defined $superior_jwt;
    my $superior_config =
      $self->_decodeEntityStatement( $superior_jwt, $anchor_jwks );
    unless ( $superior_config
        && $self->_statementValid( $superior_config, $superior_id,
            $superior_id ) )
    {
        $self->logger->error(
                "Trust chain resolution failed: invalid Entity Configuration "
              . "for superior $superior" );
        return;
    }

    # Keys that must have signed the Subordinate Statement.
    my $superior_jwks = $anchor_jwks;
    unless ($superior_jwks) {
        my $published = $superior_config->{jwks};
        return
          unless ref $published eq 'HASH'
          && ref $published->{keys} eq 'ARRAY';
        my @keys = grep { ref $_ eq 'HASH' } @{ $published->{keys} };
        return unless @keys;
        $superior_jwks = \@keys;
    }

    # The superior must have a federation_fetch_endpoint
    my $metadata = $superior_config->{metadata};
    return unless ref $metadata eq 'HASH';
    my $federation_entity = $metadata->{federation_entity};
    return unless ref $federation_entity eq 'HASH';
    my $fetch_endpoint = $federation_entity->{federation_fetch_endpoint};
    unless ( $self->isSecureUrl($fetch_endpoint) ) {
        $self->logger->error(
            "Superior $superior has no usable federation_fetch_endpoint");
        return;
    }

    # Fetch the Subordinate Statement about the subject
    my $sub_statement = $self->fetchSubordinateStatement(
        $fetch_endpoint, $subject_id, $superior_jwks, $budget );
    return unless $sub_statement;
    unless (
        $self->_statementValid( $sub_statement, $superior_id, $subject_id ) )
    {
        $self->logger->error(
"Trust chain resolution failed: Subordinate Statement from $superior does not vouch for $subject"
        );
        return;
    }

    unless ( $self->_constraintsRespected( $sub_statement, $path ) ) {
        $self->logger->error(
"Trust chain resolution failed: constraints set by $superior on $subject are not respected"
        );
        return;
    }

    # The superior vouches for the subject's keys: verify the subject's Entity
    # Configuration against them.
    my $vouched = $sub_statement->{jwks};
    return unless ref $vouched eq 'HASH' && ref $vouched->{keys} eq 'ARRAY';
    my @vouched_keys = grep { ref $_ eq 'HASH' } @{ $vouched->{keys} };
    return unless @vouched_keys;
    my $verified_subject =
      $self->_decodeEntityStatement( $subject_jwt, \@vouched_keys );
    unless ( $verified_subject
        && $self->_statementValid( $verified_subject, $subject_id,
            $subject_id ) )
    {
        $self->logger->error(
"Trust chain resolution failed: $subject is not signed by the keys $superior vouched for"
        );
        return;
    }

    # Build chain so far: [leaf_config, subordinate_statement]
    my @chain = ( $verified_subject, $sub_statement );

    # A trust anchor ends the chain.
    if ($is_anchor) {
        push @chain, $superior_config;
        return \@chain;
    }

    # Otherwise, recurse up
    my $superior_hints = $superior_config->{authority_hints};
    if ( $superior_hints && ref($superior_hints) eq 'ARRAY' ) {
        for my $next_superior_id ( $self->_candidateHints($superior_hints) ) {
            my $upper_chain = $self->_walkTrustChain(
                $superior_id,   $superior_jwt, $next_superior_id,
                $trust_anchors, $depth - 1,    $budget,
                [ @$path, $superior_id ]
            );
            if ($upper_chain) {

                # Prepend our portion
                return [ $verified_subject, $sub_statement, @$upper_chain ];
            }
        }
    }

    return;
}

# Compute the metadata of the leaf from a trust chain
# The chain is ordered: leaf, subordinate statements..., trust anchor
# The metadata stated by the immediate superior win over those of the leaf,
# then each subordinate statement may contain metadata_policy
# @param chain ArrayRef of entity statement payloads
# @param entity_type e.g. 'openid_relying_party', 'openid_provider'
# @return HashRef final metadata after policy application, or undef
sub applyMetadataPolicy {
    my ( $self, $chain, $entity_type ) = @_;

    return unless ref $chain eq 'ARRAY' && ref $chain->[0] eq 'HASH';

    # Start with the leaf's own metadata
    my $leaf = $chain->[0];
    my $leaf_metadata = $leaf->{metadata};
    return unless ref $leaf_metadata eq 'HASH';
    my $metadata = $leaf_metadata->{$entity_type};
    unless ( ref $metadata eq 'HASH' ) {
        $self->logger->error("Leaf entity has no metadata for $entity_type");
        return;
    }

    # Deep copy to avoid modifying original
    $metadata = from_json( to_json($metadata) );

    # The immediate superior may state metadata of its subordinate: they replace
    # the ones of the leaf, before any policy.
    my $superior = $chain->[1];
    if ( ref $superior eq 'HASH' and exists $superior->{metadata} ) {
        my $stated = $superior->{metadata};
        return unless ref $stated eq 'HASH';
        if ( exists $stated->{$entity_type} ) {
            return unless ref $stated->{$entity_type} eq 'HASH';
            $stated = from_json( to_json( $stated->{$entity_type} ) );
            $metadata = { %$metadata, %$stated };
        }
    }

    # Apply policies from each statement in the chain (skip leaf at index 0)
    for my $i ( 1 .. $#$chain ) {
        my $statement = $chain->[$i];
        next unless ref $statement eq 'HASH';

        # Only defined for Subordinate Statements, not for the last statement
        # which is the Entity Configuration of the anchor
        if ( $i < $#$chain and ref $statement->{constraints} eq 'HASH' ) {
            my $types = $statement->{constraints}->{allowed_entity_types};
            if ( $types and !grep { $_ eq $entity_type } @$types ) {
                $self->logger->error(
                    "Entity type $entity_type is not allowed by "
                      . $self->_logExcerpt( $statement->{iss} ) );
                return;
            }
        }
        next unless exists $statement->{metadata_policy};
        my $statements = $statement->{metadata_policy};
        return unless ref $statements eq 'HASH';
        next unless exists $statements->{$entity_type};
        my $policy = $statements->{$entity_type};
        return unless ref $policy eq 'HASH';

        return unless $self->_applyPolicy( $metadata, $policy );
    }

    return $metadata;
}

# Apply a single level of metadata policy to metadata
sub _applyPolicy {
    my ( $self, $metadata, $policy ) = @_;

    return unless ref $metadata eq 'HASH' && ref $policy eq 'HASH';

    for my $claim ( keys %$policy ) {
        my $operators = $policy->{$claim};
        my $name      = $self->_logExcerpt($claim);
        unless ( ref $operators eq 'HASH' ) {
            $self->logger->error("Policy for $name must be an object");
            return;
        }

        # Operators taking a list of values must actually hold one; refusing
        # the whole policy is safer than dereferencing a scalar.
        for my $operator (qw(one_of subset_of superset_of add)) {
            next unless exists $operators->{$operator};
            unless ( ref $operators->{$operator} eq 'ARRAY' ) {
                $self->logger->error(
                    "Policy operator $operator for $name must be an array");
                return;
            }
            if ( grep { ref $_ } @{ $operators->{$operator} } ) {
                $self->logger->error(
                    "Policy operator $operator for $name must hold scalars");
                return;
            }
        }

        # The order below is the one of the specification.

        # 'value' operator: override the claim value, null removes the claim
        if ( exists $operators->{value} ) {
            if ( defined $operators->{value} ) {
                $metadata->{$claim} = $operators->{value};
            }
            else {
                delete $metadata->{$claim};
            }
        }

        # 'add' operator: add values to an array claim, created if needed
        if ( exists $operators->{add} ) {
            my $values =
              exists $metadata->{$claim} ? $metadata->{$claim} : [];
            if ( ref $values eq 'ARRAY' ) {
                my %has = map { $_ => 1 } @$values;
                $metadata->{$claim} =
                  [ @$values, grep { !$has{$_}++ } @{ $operators->{add} } ];
            }
        }

        # 'default' operator: set if not present
        if ( exists $operators->{default} && !exists $metadata->{$claim} ) {
            $metadata->{$claim} = $operators->{default};
        }

        # 'one_of' operator: value must be one of the listed values
        if ( exists $operators->{one_of} && exists $metadata->{$claim} ) {
            my %allowed = map { $_ => 1 } @{ $operators->{one_of} };
            unless ( $allowed{ $metadata->{$claim} } ) {
                $self->logger->warn(
                    "Policy violation: $name value not in one_of");
                return;
            }
        }

        # 'subset_of' operator: all values must be in the allowed set
        if ( exists $operators->{subset_of} && exists $metadata->{$claim} ) {
            if ( ref( $metadata->{$claim} ) eq 'ARRAY' ) {
                my %allowed = map { $_ => 1 } @{ $operators->{subset_of} };
                $metadata->{$claim} =
                  [ grep { $allowed{$_} } @{ $metadata->{$claim} } ];
            }
        }

        # 'superset_of' operator: must already contain all required values
        if ( exists $operators->{superset_of} && exists $metadata->{$claim} ) {
            unless ( ref( $metadata->{$claim} ) eq 'ARRAY' ) {
                $self->logger->warn(
                    "Policy violation: $name is not an array for superset_of"
                );
                return;
            }
            my %has = map { $_ => 1 } @{ $metadata->{$claim} };
            for my $required ( @{ $operators->{superset_of} } ) {
                unless ( $has{$required} ) {
                    $self->logger->warn(
                        "Policy violation: $name does not contain required value "
                          . $self->_logExcerpt($required)
                    );
                    return;
                }
            }
        }

        # 'essential' operator: claim must be present
        if ( $operators->{essential} && !exists $metadata->{$claim} ) {
            $self->logger->error(
                "Policy violation: essential claim $name is missing");
            return;
        }
    }

    return 1;
}

# Crypt::JWT inflates the payload of a JWS whose header has "zip", even with
# ignore_signature, and without limit before 0.038. No statement needs it. The
# JSON serialization, also known to Crypt::JWT, is refused: only the compact
# one is defined for statements, and its header is the one checked here. No
# extension of "crit" is supported (RFC 7515, 4.1.11).
sub _isPlainJws {
    my ( $self, $jwt ) = @_;
    my ($part) = $jwt =~ /\A([\w-]+)\.[\w-]*\.[\w-]*\z/a or return 0;
    my $header = eval { JSON::decode_json( decode_base64url($part) ) };
    return 0 unless ref $header eq 'HASH';
    return ( exists $header->{zip} or exists $header->{crit} ) ? 0 : 1;
}

# Decode and optionally verify an entity statement JWT
# @param jwt_string the raw JWT
# @param jwks optional ArrayRef of JWK hashes for verification
# @return HashRef payload, or undef
sub _decodeEntityStatement {
    my ( $self, $jwt_string, $jwks ) = @_;

    return unless defined $jwt_string && !ref $jwt_string;

    # Remove whitespace
    $jwt_string =~ s/\s//g;
    return unless length $jwt_string;

    unless ( $self->_isPlainJws($jwt_string) ) {
        $self->logger->error( 'Entity Statement is compressed, malformed or '
              . 'has critical headers' );
        return;
    }

    my $payload;
    if ($jwks) {

        # Verify signature against provided JWKS
        $payload = eval {
            decode_jwt(
                token    => $jwt_string,
                kid_keys => { keys => $jwks },
            );
        };
        if ($@) {
            $self->logger->error("Failed to decode Entity Statement: "
                  . $self->_logExcerpt($@) );
            return;
        }
    }
    else {

        # Self-signed: extract payload first, then verify with embedded JWKS
        $payload =
          eval { decode_jwt( token => $jwt_string, ignore_signature => 1, ); };
        if ($@) {
            $self->logger->error("Failed to decode Entity Statement: "
                  . $self->_logExcerpt($@) );
            return;
        }

        if ( $payload && !ref $payload ) {
            $payload = eval { from_json($payload) };
            if ($@) {
                $self->logger->error(
                    "Invalid Entity Statement payload JSON: "
                  . $self->_logExcerpt($@) );
                return;
            }
        }

        unless ( ref $payload eq 'HASH' ) {
            $self->logger->error(
                'Entity Statement payload is not a JSON object');
            return;
        }

        my $embedded_jwks = $payload->{jwks};
        unless ( ref $embedded_jwks eq 'HASH'
            && ref $embedded_jwks->{keys} eq 'ARRAY'
            && @{ $embedded_jwks->{keys} } )
        {
            $self->logger->error(
                'Entity Configuration has no usable jwks');
            return;
        }

        # Re-verify with the embedded keys
        eval {
            decode_jwt(
                token    => $jwt_string,
                kid_keys => $embedded_jwks,
            );
        };
        if ($@) {
            $self->logger->error(
                "Entity Statement self-signature verification failed: "
                  . $self->_logExcerpt($@) );
            return;
        }
    }

    # Handle JSON string payload (Crypt::JWT may return string)
    if ( $payload && !ref $payload ) {
        $payload = eval { from_json($payload) };
        if ($@) {
            $self->logger->error("Invalid Entity Statement payload JSON: "
                  . $self->_logExcerpt($@) );
            return;
        }
    }

    unless ( ref $payload eq 'HASH' ) {
        $self->logger->error(
            'Entity Statement payload is not a JSON object');
        return;
    }

    return $payload;
}

sub _detectKeyType {
    my ( $self, $key_pem ) = @_;
    if ( $key_pem =~ /EC/ ) {
        return 'EC';
    }
    return 'RSA';
}

1;
