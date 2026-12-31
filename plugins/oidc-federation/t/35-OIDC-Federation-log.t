use warnings;
use strict;
use utf8;
use Test::More;
use Crypt::JWT qw(encode_jwt);
use Crypt::PK::RSA;
use MIME::Base64 qw(encode_base64url);
use JSON qw(to_json);

# Everything a remote entity or an anonymous caller can choose may be logged:
# it must stay on one short line, without control characters.
{

    package T::Logger;
    our @lines;
    sub new { bless {}, shift }
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { push @lines, $_[1] };
    }

    package T::Oidc;
    sub rpOptions { return $_[0] }

    package T::Req;
    sub data { return $_[0] }
}
require Lemonldap::NG::Portal::Main;
require Lemonldap::NG::Portal::Plugins::OpenIDFederation;
{

    package T::Federation;
    our @ISA = ('Lemonldap::NG::Portal::Plugins::OpenIDFederation');
    our ( %served, $chain, $rps );
    sub conf         { return {} }
    sub logger       { return T::Logger->new }
    sub userLogger   { return T::Logger->new }
    sub trustAnchors { return $_[0]->{anchors} || {} }
    sub oidc         { return bless { %{ $rps || {} } }, 'T::Oidc' }
    sub _fetchJwt    { return $served{ $_[1] } }

    sub resolveTrustChain {
        my $self = shift;
        return $chain->() if $chain;
        return $self->_resolveTrustChain(@_);
    }
}
my $fed  = bless { _resolvedRPs => {} }, 'T::Federation';
my $evil = "x\nforged\r\e[31m\x{7f}\x{85}é" . 'A' x 1000;

# $count: how many lines must hold the text of the attacker
sub check {
    my ( $name, $count, $code ) = @_;
    @T::Logger::lines = ();
    eval { $code->(); 1 } or fail("$name: $@");
    my $found = grep { /forged/ } @T::Logger::lines;
    is( $found, $count, "$name is logged" ) or explain \@T::Logger::lines;
    ok( !( grep { /[^\x20-\x7E]/ or length > 700 } @T::Logger::lines ),
        "$name: short and printable" )
      or explain \@T::Logger::lines;
}

subtest 'URLs hold printable ASCII only' => sub {
    foreach ( "\n", "\r", "\t", "\0", "\e", "\x7f", ' ', "\x{85}",
        "\x{e9}", "\x{2028}" ) {
        ok( !$fed->isSecureUrl("https://a.example/${_}x"),
            sprintf 'character %02x', ord );
        ok( !$fed->isSecureUrl("https://a.example/$_"),
            sprintf 'final character %02x', ord );
        ok( !$fed->isSecureUrl("${_}https://a.example/"),
            sprintf 'first character %02x', ord );
    }
    ok( $fed->isSecureUrl('https://a.example/x%20y'), 'usual URL' );
};

# Keys and statements
my $pk = Crypt::PK::RSA->new;
$pk->generate_key(256);
my $jwk = { %{ $pk->export_key_jwk( 'public', 1 ) }, kid => 'k' };

sub statement {
    my ( $payload, %header ) = @_;
    return encode_jwt(
        payload       => { exp => time + 600, iat => time, %$payload },
        alg           => 'RS256',
        key           => $pk,
        extra_headers =>
          { typ => 'entity-statement+jwt', kid => 'k', %header },
    );
}

# Without key: a header and a payload as they are
sub raw {
    return join '.', map { encode_base64url($_) } @_, 'sig';
}

subtest 'messages of Crypt::JWT and JSON' => sub {
    my $header = sub { return to_json( {@_}, { utf8 => 1 } ) };
    my $dup    = { keys => [ map { { %$jwk, kid => $evil } } 1, 2 ] };
    my $kty    = { keys => [ { kty => $evil, kid => 'k' } ] };
    my @cases  = (
        [ 'kid', $header->( alg => 'RS256', kid => $evil ), {} ],
        [ 'alg', $header->( alg => $evil,   kid => 'k' ),   {} ],
        [ 'duplicate kid', $header->( alg => 'RS256', kid => $evil ), $dup ],
        [ 'kty',           $header->( alg => 'RS256', kid => 'k' ),   $kty ],
    );
    foreach (@cases) {
        my ( $name, $head, $jwks ) = @$_;
        $jwks = { keys => [$jwk] } unless $jwks->{keys};
        my $payload = to_json( { jwks => $jwks }, { utf8 => 1 } );
        foreach my $given ( undef, $jwks->{keys} ) {
            @T::Logger::lines = ();
            is( $fed->_decodeEntityStatement( raw( $head, $payload ), $given ),
                undef, "$name is refused" );
            ok( scalar(@T::Logger::lines), 'and logged' );
            ok( !( grep { /[^\x20-\x7E]/ or length > 350 } @T::Logger::lines ),
                "$name: short and printable" )
              or explain \@T::Logger::lines;
        }
    }
    @T::Logger::lines = ();
    is( $fed->_decodeEntityStatement(
            raw( '{"alg":"RS256"}', "[\e[31m\nforged" ) ),
        undef, 'bad JSON is refused'
    );
    ok( !( grep { /[^\x20-\x7E]/ or length > 350 } @T::Logger::lines ),
        'bad JSON: short and printable' );
};

subtest 'entity identifiers' => sub {

    # Control characters are refused before: only the length matters
    my $c1   = '/forged' . 'A' x 1000;
    my $leaf = "https://leaf.example$c1";
    my $sup  = "https://sup.example$c1";
    my $wk   = '/.well-known/openid-federation';
    my %self = ( jwks => { keys => [$jwk] } );
    my $serve = sub {
        my ( $id, %more ) = @_;
        $T::Federation::served{"$id$wk"} =
          statement( { iss => $id, sub => $id, %self, %more } );
    };
    my $resolve = sub { $fed->resolveRPFromFederation( undef, $leaf, {} ) };

    $serve->( $leaf, sub => 'https://other.example' );
    check( 'leaf with a wrong subject', 2, $resolve );
    $serve->($leaf);
    check( 'leaf without hint', 2, $resolve );
    $serve->( $leaf, authority_hints => [$sup] );
    $serve->( $sup, sub => 'https://other.example' );
    check( 'superior with a wrong subject', 3, $resolve );
    $serve->( $sup, metadata => { federation_entity => {} } );
    check( 'superior without endpoint', 3, $resolve );
    $serve->(
        $sup,
        metadata => {
            federation_entity =>
              { federation_fetch_endpoint => 'https://sup.example/fetch' }
        }
    );
    no warnings qw(redefine once);
    my %sub = ( iss => $sup, sub => 'https://other.example' );
    local *T::Federation::fetchSubordinateStatement =
      sub { return { exp => time + 600, iat => time, %self, %sub } };
    check( 'superior that does not vouch', 3, $resolve );
    $sub{sub} = $leaf;
    my $other = Crypt::PK::RSA->new;
    $other->generate_key(256);
    $sub{jwks} = {
        keys => [ { %{ $other->export_key_jwk( 'public', 1 ) }, kid => 'k' } ]
    };
    check( 'leaf signed by another key', 3, $resolve );
};

subtest 'metadata policies' => sub {
    foreach (
        [ 'list operator',   {}, { one_of => 'x' } ],
        [ 'scalars',         {}, { one_of => [ {} ] } ],
        [ 'one_of',          { $evil => 'a' }, { one_of      => ['b'] } ],
        [ 'superset_of',     { $evil => 'a' }, { superset_of => ['b'] } ],
        [ 'superset_of (2)', { $evil => [] },  { superset_of => [$evil] } ],
        [ 'essential',       {},               { essential   => 1 } ],
      )
    {
        my ( $name, $metadata, $operators ) = @$_;
        check( $name, 1,
            sub { $fed->_applyPolicy( $metadata, { $evil => $operators } ) } );
    }
};

subtest 'resolution and registration' => sub {
    my $id  = 'https://leaf.example/forged' . 'A' x 1000;
    my $key = $fed->_federationConfKey($id);
    my $run = sub { $fed->resolveRPFromFederation( undef, $id, {} ) };
    my $reg = sub {
        $fed->federationRegistrationCheck(
            bless( {}, 'T::Req' ),
            {
                trust_chain                => 1,
                token_endpoint_auth_method => 'private_key_jwt',
                client_id                  => $evil,
            }
        );
    };
    my $rp = sub {
        return [ {
                metadata => { openid_relying_party => {@_} },
                jwks     => { keys => [] },
            }
        ];
    };

    local $T::Federation::chain = sub { die $evil };
    check( 'exception in a resolution',   2, $run );
    check( 'exception in a registration', 1, $reg );
    local $T::Federation::chain = sub { return };
    check( 'registration without chain', 1, $reg );
    local $T::Federation::chain =
      sub { return $rp->( redirect_uris => ["http://$evil"] ) };
    check( 'redirect_uri', 3, $run );
    check( 'registration metadata', 1, $reg );

    local $T::Federation::chain = sub {
        return $rp->(
            redirect_uris              => ['https://a.example/'],
            token_endpoint_auth_method => 'private_key_jwt'
        );
    };
    check( 'approved registration', 1, $reg );
    local $T::Federation::rps =
      { $key => { oidcRPMetaDataOptionsClientID => 'x' } };
    check( 'key in use', 3, $run );
    local $T::Federation::rps =
      { other => { oidcRPMetaDataOptionsClientID => $evil } };
    check( 'registration conflict', 1, $reg );
    my $save = sub {
        my $jwks = shift;
        $fed->federationRegisterClient(
            bless(
                {
                    federationChain => [ { jwks => { keys => $jwks } } ],
                    federationEntityId    => $evil,
                    federationRpMetadata =>
                      $rp->(
                        redirect_uris              => ['https://a.example/'],
                        token_endpoint_auth_method => 'private_key_jwt'
                      )->[0]->{metadata}->{openid_relying_party},
                },
                'T::Req'
            ),
            {},
            {}
        );
    };
    check( 'saved without key', 1, sub { $save->( [] ) } );
    check( 'saved in conflict', 1, sub { $save->( [$jwk] ) } );

    no warnings qw(redefine once);
    local *T::Federation::applyMetadataPolicy = sub { die $evil };
    check( 'exception in a policy',              3, $run );
    check( 'exception in a registration policy', 1, $reg );
};

done_testing();
