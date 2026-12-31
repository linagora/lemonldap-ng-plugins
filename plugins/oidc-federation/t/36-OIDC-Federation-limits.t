use warnings;
use strict;
use Test::More;
use Crypt::JWT qw(encode_jwt);
use Crypt::PK::RSA;
use File::Temp qw(tempdir);
use HTTP::Response;
use IO::Handle;
use JSON qw(to_json);
use POSIX ();

# What a superior may forbid, and what an anonymous caller may cost. The user
# agent is replaced: no network here.
{

    package T::Logger;
    our @lines;
    sub new { bless {}, shift }
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { push @lines, $_[1] };
    }

    package T::Agent;
    our ( %served, @asked );
    sub new     { bless {}, shift }
    sub timeout { return 1 }

    sub get {
        my ( $self, $url ) = @_;
        push @asked, $url;
        my $body = $served{$url};
        return HTTP::Response->new( 200, 'OK', [], $body ) if defined $body;
        return HTTP::Response->new( 404, 'Not found' );
    }

    package T::Federation;
    use Mouse;
    has conf   => ( is => 'rw', default => sub { {} } );
    has logger => ( is => 'rw', default => sub { T::Logger->new } );
    has p      => ( is => 'rw', default => sub { {} } );
    with 'Lemonldap::NG::Portal::Lib::OpenIDFederation';
}

my $dir = tempdir( CLEANUP => 1 );
my $pk  = Crypt::PK::RSA->new;
$pk->generate_key(256);
my $jwk  = { %{ $pk->export_key_jwk( 'public', 1 ) }, kid => 'k' };
my $jwks = { keys => [$jwk] };

sub federation {
    my (%conf) = @_;
    %conf = (
        oidcFederationCacheTTL     => 0,
        oidcFederationTrustAnchors => { 'https://ta.example' => {} },
        localSessionStorageOptions => { cache_root => $dir },
        %conf
    );
    @T::Agent::asked = @T::Logger::lines = ();
    return T::Federation->new( conf => \%conf, ua => T::Agent->new );
}

sub statement {
    my ( $payload, %header ) = @_;
    return encode_jwt(
        payload => { exp => time + 600, iat => time, jwks => $jwks, %$payload },
        alg     => 'RS256',
        key     => $pk,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'k', %header },
    );
}

# leaf -> mid -> top -> ta. $more{X} is added to the statement about X.
my @names = qw(leaf mid top ta);

sub serve {
    my ( $more, $hosts, $depth ) = @_;
    my @ids =
      map { 'https://' . ( $hosts->{$_} || "$_.example" ) } @names;
    splice @ids, $depth, 3 - $depth if $depth;
    my @about = @names;
    splice @about, $depth, 3 - $depth if $depth;
    %T::Agent::served = ();
    for my $i ( 0 .. $#ids ) {
        my $id = $ids[$i];
        $T::Agent::served{"$id/.well-known/openid-federation"} = statement( {
                iss => $id,
                sub => $id,
                $ids[ $i + 1 ] ? ( authority_hints => [ $ids[ $i + 1 ] ] ) : (),
                metadata => {
                    $i
                    ? ( federation_entity =>
                          { federation_fetch_endpoint => "$id/fetch" } )
                    : ( openid_relying_party => { client_name => 'leaf' } )
                },
            }
        );
        next unless $i;
        my $uri = URI->new("$id/fetch");
        $uri->query_form( sub => $ids[ $i - 1 ] );
        $T::Agent::served{$uri} = statement( {
                iss => $id,
                sub => $ids[ $i - 1 ],
                %{ $more->{ $about[ $i - 1 ] } || {} }
            }
        );
    }
    return $ids[0];
}

sub resolves {
    my ( $more, $hosts, $depth ) = @_;
    my $leaf    = serve( $more, $hosts || {}, $depth );
    my $fed     = federation();
    my $anchors = { 'https://ta.example' => { jwks => $jwks } };
    my $chain   = $fed->resolveTrustChain( $leaf, $anchors ) or return 0;
    return $fed->applyMetadataPolicy( $chain, 'openid_relying_party' ) ? 1 : 0;
}

sub constraint { return { constraints => {@_} } }

subtest 'constraints of the superiors' => sub {
    ok( resolves( {} ), 'control: no constraint' );

    my $len = sub { constraint( max_path_length => $_[0] ) };
    ok( resolves( { leaf => $len->(0) } ), 'no intermediate below mid' );
    ok( resolves( { mid  => $len->(1) } ), 'one intermediate allowed' );
    ok( !resolves( { mid => $len->(0) } ), 'one intermediate too many' );
    ok( resolves( { top  => $len->(2) } ), 'two intermediates allowed' );
    ok( !resolves( { top => $len->(1) } ), 'two intermediates, one allowed' );
    ok( resolves( { leaf => $len->(0) }, {}, 1 ), 'anchor and leaf only' );
    ok( !resolves( { leaf => $len->($_) } ), 'malformed length' )
      for ( -1, 'x', undef, [], 1.5 );

    my $names = sub { constraint( naming_constraints => {@_} ) };
    my $all   = [ 'leaf.example', 'mid.example' ];
    ok( resolves( { mid => $names->( permitted => $all ) } ), 'permitted' );
    ok( !resolves( { mid => $names->( permitted => ['leaf.example'] ) } ),
        'an intermediate must be permitted too' );
    ok( !resolves( { mid => $names->( permitted => ['mid.example'] ) } ),
        'leaf not permitted' );
    ok( !resolves( { mid => $names->( permitted => [] ) } ),
        'nothing permitted' );
    ok( !resolves( { mid => $names->( excluded => ['LEAF.example'] ) } ),
        'leaf excluded, whatever the case' );
    ok(
        !resolves( {
                mid =>
                  $names->( permitted => $all, excluded => ['leaf.example'] )
            }
        ),
        'excluded wins'
    );
    ok( !resolves( { leaf => $names->( excluded => ['evil.example'] ) },
            { leaf => 'evil.example.' } ),
        'final dot in the host' );

    my $sub = { leaf => 'a.b.org.example' };
    ok( resolves( { leaf => $names->( permitted => ['.org.example'] ) }, $sub ),
        'domain' );
    ok( !resolves( { leaf => $names->( permitted => ['org.example'] ) }, $sub ),
        'a host does not include its domain' );
    for my $host (qw(org.example xorg.example)) {
        ok(
            !resolves(
                { leaf => $names->( permitted => ['.org.example'] ) },
                { leaf => $host }
            ),
            "$host is not below .org.example"
        );
    }
    ok( !resolves( { leaf => constraint( naming_constraints => $_ ) } ),
        'malformed naming_constraints' )
      for ( undef, 'x', { permitted => 'x' }, { excluded => [ {} ] } );

    my $types = sub { constraint( allowed_entity_types => $_[0] ) };
    ok( resolves( { top => $types->( ['openid_relying_party'] ) } ),
        'type allowed' );
    ok( !resolves( { top => $types->($_) } ), 'type not allowed or malformed' )
      for ( ['openid_provider'], [], 'openid_relying_party', undef );

    ok( !resolves( { leaf => { constraints => $_ } } ), 'not an object' )
      for ( 'x', [], undef );
    ok( resolves( { leaf => constraint( other => 1 ) } ),
        'an unknown constraint is ignored, as specified' );
};

subtest 'what is not understood is refused' => sub {
    my $policy = sub {
        my ( $operators, @crit ) = @_;
        return {
            metadata_policy =>
              { openid_relying_party => { client_name => $operators } },
            @crit ? ( metadata_policy_crit => $crit[0] ) : ()
        };
    };
    for my $who (qw(leaf mid top)) {
        ok( !resolves( { $who => $policy->( { regexp => 'x' }, ['regexp'] ) } ),
            "critical operator, statement about $who" );
    }
    ok( resolves( { mid => $policy->( { regexp => 'x' } ) } ),
        'an unknown operator which is not critical is ignored, as specified' );
    ok( resolves( { mid => $policy->( { value => 'x' }, ['value'] ) } ),
        'known operator' );
    ok( !resolves( { mid => $policy->( { value => 'x' }, $_ ) } ),
        'malformed metadata_policy_crit' )
      for ( 'value', undef, [undef], [ [] ] );
    ok( !resolves( { mid => $policy->('x') } ), 'malformed operators' );
    ok( !resolves( { mid => { crit => ['x'], x => 1 } } ), 'critical claim' );

    my $fed = federation();
    ok( $fed->_decodeEntityStatement( statement( {} ), [$jwk] ), 'control' );
    ok(
        !$fed->_decodeEntityStatement(
            statement( {}, crit => ['x'], x => 1 ), [$jwk]
        ),
        'critical header'
    );
};

subtest 'loops and useless resolutions' => sub {
    my $fed = federation();
    my $id  = 'https://loop.example';
    %T::Agent::served = (
        "$id/.well-known/openid-federation" => statement( {
                iss             => $id,
                sub             => $id,
                authority_hints => [$id],
                metadata        => {
                    federation_entity =>
                      { federation_fetch_endpoint => "$id/fetch" }
                },
            }
        ),
        "$id/fetch?sub=https%3A%2F%2Floop.example" =>
          statement( { iss => $id, sub => $id } ),
    );
    my $anchors = { 'https://ta.example' => { jwks => $jwks } };
    ok( !$fed->resolveTrustChain( $id, $anchors ), 'loop refused' );
    is( scalar(@T::Agent::asked), 1, 'with one request' );

    $fed = federation();
    ok( !$fed->resolveTrustChain( $id, {} ), 'no trust anchor' );
    is( scalar(@T::Agent::asked), 0, 'no request' );
};

subtest 'policy operators' => sub {
    my $fed   = federation();
    my $apply = sub {
        my ( $metadata, $operators ) = @_;
        my $copy = {%$metadata};
        return 'refused' unless $fed->_applyPolicy( $copy, { x => $operators } );
        return $copy;
    };
    for my $case (
        [ 'add: absent', {}, { add => ['a'] }, { x => ['a'] } ],
        [ 'add: nothing', {}, { add => [] }, { x => [] } ],
        [
            'add: present', { x => ['a'] },
            { add => [ 'b', 'a', 'b' ] }, { x => [ 'a', 'b' ] }
        ],
        [
            'add before default', {},
            { default => ['d'], add => ['a'] }, { x => ['a'] }
        ],
        [
            'add before superset_of', { x => ['a'] },
            { add => ['b'], superset_of => ['b'] }, { x => [ 'a', 'b' ] }
        ],
        [
            'add before subset_of', { x => ['a'] },
            { add => ['b'], subset_of => ['a'] }, { x => ['a'] }
        ],
        [
            'value before add', { x => ['a'] },
            { value => ['v'], add => ['b'] }, { x => [ 'v', 'b' ] }
        ],
        [
            'default before one_of', {},
            { default => 'd', one_of => ['a'] }, 'refused'
        ],
        [
            'subset_of before superset_of', { x => [ 'a', 'b' ] },
            { subset_of => ['a'], superset_of => ['b'] }, 'refused'
        ],
        [ 'add satisfies essential', {}, { add => ['a'], essential => 1 },
            { x => ['a'] } ],
        [ 'value: null', { x => 'a', y => 1 }, { value => undef }, { y => 1 } ],
        [ 'value: null, absent', {}, { value => undef }, {} ],
        [
            'value: null and essential', { x => 'a' },
            { value => undef, essential => 1 }, 'refused'
        ],
      )
    {
        my ( $name, $metadata, $operators, $expected ) = @$case;
        is_deeply( $apply->( $metadata, $operators ), $expected, $name );
    }

    my $operand = ['a'];
    my $copy    = {};
    $fed->_applyPolicy( $copy, { x => { add => $operand } } );
    push @{ $copy->{x} }, 'b';
    is_deeply( $operand, ['a'], 'the statement, which is cached, is unchanged' );
};

subtest 'the caches are bounded' => sub {
    my $fed   = federation();
    my %cache = map { $_ => { expire => $_ } } 1 .. 1100;
    $fed->_trimCache( \%cache );
    is( scalar( keys %cache ), 1000, 'size' );
    ok( !$cache{100} && $cache{101}, 'the oldest ones are removed' );
};

# Run $code in $count processes, which all wait for the end of the test
sub children {
    my ( $count, $code ) = @_;
    my @kids;
    for ( 1 .. $count ) {
        pipe my $out,     my $kidOut or die $!;
        pipe my $kidWait, my $go     or die $!;
        my $pid = fork // die $!;
        if ( !$pid ) {
            close $_ for $out, $go, map { $_->{go} } @kids;
            my $slot = $code->();
            syswrite $kidOut, $slot ? 1 : 0;
            sysread $kidWait, my $buf, 1;
            POSIX::_exit(0);
        }
        close $_ for $kidOut, $kidWait;
        push @kids, { pid => $pid, out => $out, go => $go };
    }
    for (@kids) { sysread $_->{out}, $_->{got}, 1 }
    return @kids;
}

sub finish {
    for (@_) { close $_->{go}; waitpid $_->{pid}, 0 }
}

subtest 'resolutions running at the same time, all processes together' => sub {
    my $anchors = { 'https://ta.example' => { jwks => $jwks } };
    for my $max ( undef, 1, 3 ) {
        my $fed = federation( oidcFederationMaxResolutions => $max );
        my $n   = $max // 2;
        my @kids = children( 6, sub { return $fed->_resolutionSlot } );
        is( scalar( grep { $_->{got} } @kids ), $n, "$n at most" );

        my $leaf = serve( {}, {} );
        my $busy = federation(
            oidcFederationMaxResolutions => $max,
            oidcFederationCacheTTL       => 60
        );
        ok( !$busy->resolveTrustChain( $leaf, $anchors ), 'refused' );
        is( scalar(@T::Agent::asked), 0, 'at once, without request' );
        ok( !%{ $busy->_chainCache }, 'and the refusal is not cached' );

        # Even if a process is killed
        my @holders = grep { $_->{got} } @kids;
        kill KILL => $holders[0]->{pid};
        waitpid $holders[0]->{pid}, 0;
        ok( $busy->resolveTrustChain( $leaf, $anchors ), 'free slot' );
        ok( $busy->_resolutionSlot, 'which is given back' );
        finish(@kids);
    }

    my $fed = federation( oidcFederationMaxResolutions => 1 );
    serve( {}, {} );
    no warnings 'redefine';
    local *T::Federation::_resolveTrustChain = sub { die "x\n" };
    eval { $fed->resolveTrustChain( 'https://leaf.example', $anchors ) };
    is( $@, "x\n", 'exception' );
    ok( $fed->_resolutionSlot, 'the slot is given back' );

    # A child process shares the lock, and may live longer
    my $child;
    local *T::Federation::_resolveTrustChain = sub {
        $child = fork // die $!;
        return if $child;
        sleep 30;
        POSIX::_exit(0);
    };
    $fed->resolveTrustChain( 'https://leaf.example', $anchors );
    ok( $fed->_resolutionSlot, 'even with a child process' );
    kill KILL => $child;
    waitpid $child, 0;

    for my $case (
        [ undef,  2 ], [ '',  2 ], [ 0, 2 ], [ -1, 2 ], [ '0.5', 2 ],
        [ '2.7',  2 ], [ 'abc', 2 ], [ "3\n", 2 ], [ '3x', 2 ], [ 1, 1 ],
        [ '3', 3 ]
      )
    {
        my ( $value, $expected ) = @$case;
        my $fed = federation( oidcFederationMaxResolutions => $value );
        my @slots;
        while ( my $slot = $fed->_resolutionSlot ) { push @slots, $slot }
        is( scalar(@slots), $expected,
            to_json( [$value] ) . " gives $expected" );
    }
};

subtest 'directory of the locks' => sub {
    my $lock = federation()->_lockDir;
    like( $lock, qr/\A\Q$dir\E\//, 'in the cache directory' );
    is( ( stat $lock )[2] & 077, 0, 'private' );

    chmod 0777, $lock;
    ok( !federation()->_resolutionSlot, 'writable by others: refused' );
    chmod 0700, $lock;

    my $other = tempdir( CLEANUP => 1 );
    symlink $lock, "$other/oidc-federation-$>" or die $!;
    ok(
        !federation( localSessionStorageOptions => { cache_root => $other } )
          ->_resolutionSlot,
        'symbolic link: refused'
    );

    local $ENV{TMPDIR} = tempdir( CLEANUP => 1 );
    for my $root ( undef, '', '/nonexistent' ) {
        ok(
            federation( localSessionStorageOptions => { cache_root => $root } )
              ->_resolutionSlot,
            'no cache directory: temporary one'
        );
    }
};

done_testing();
