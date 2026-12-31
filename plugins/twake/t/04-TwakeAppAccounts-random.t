use strict;
use warnings;
use Test::More;
use IO::String;
use JSON         qw(from_json to_json);
use Digest::SHA  qw(sha1);
use MIME::Base64 qw(decode_base64);

# Record every rand() call made by the plugin or by String::Random on its
# behalf. The override must be installed before these modules are compiled.
our @RAND_CALLERS;

BEGIN {
    *CORE::GLOBAL::rand = sub (;$) {
        my $caller = caller;
        push @main::RAND_CALLERS, $caller
          if $caller =~ /TwakeAppAccounts|^String::Random$/;
        return @_ ? CORE::rand( $_[0] ) : CORE::rand();
    };
    require 't/test-lib.pm';
}

# A recording LDAP for a user who has no account yet
{

    package t::Mesg;
    sub new     { my ( $class, %args ) = @_; return bless {%args}, $class }
    sub code    { return $_[0]->{code} || 0 }
    sub error   { return '' }
    sub entries { return $_[0]->{entry} || () }
    sub count   { return 0 }

    package t::Ldap;
    our @ADDS;
    sub new      { return bless {}, shift }
    sub root_dse { return 1 }
    sub bind     { return t::Mesg->new }

    # Only the new account is read back
    sub search {
        my ( $self, %args ) = @_;
        return t::Mesg->new( ( $args{scope} eq 'base' ) ? ( entry => 1 ) : () );
    }
    sub modify   { return t::Mesg->new( code => 32 ) }

    sub add {
        my ( $self, $dn, %args ) = @_;
        push @ADDS, { dn => $dn, @{ $args{attrs} } };
        return t::Mesg->new;
    }
}

my $client = LLNG::Manager::Test->new( {
        ini => {
            logLevel           => 'error',
            domain             => 'example.com',
            portal             => 'http://auth.example.com/',
            authentication     => 'Demo',
            userDB             => 'Same',
            customPlugins      => '::Plugins::TwakeAppAccounts',
            twakeAppLdapBranch => 'ou=accounts,dc=example,dc=com',
            portalUserAttr     => 'uid',
        }
    }
);

my $query = 'user=dwho&password=dwho';
my $res   = $client->_post(
    '/',
    IO::String->new($query),
    length => length($query),
    accept => 'text/html',
);
my $id = expectCookie($res);
( my $token ) =
  $client->_get(
    '/deviceaccounts',
    accept => 'text/html',
    cookie => "lemonldap=$id",
  )->[2]->[0] =~ /id="token" value="([^"]+)"/;

my $plugin =
  $client->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'};
$plugin->ldap( t::Ldap->new );

# Create an account and return what was answered and stored
sub add {
    @t::Ldap::ADDS = ();
    my $body = to_json( { token => $token } );
    my $res  = $client->_post(
        '/deviceaccounts/add',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        cookie => "lemonldap=$id",
    );
    die "add failed: $res->[0]" unless $res->[0] == 200;
    my $account = from_json( $res->[2]->[0] );
    my ($hash) = $t::Ldap::ADDS[0]->{userPassword} =~ /^\{SSHA\}(.+)$/
      or die 'not an SSHA value';
    my $raw = decode_base64($hash);
    return {
        uid     => $account->{uid},
        pwd     => $account->{pwd},
        stored  => $t::Ldap::ADDS[0]->{userPassword},
        outlook => $t::Ldap::ADDS[1]->{userPassword},
        digest  => substr( $raw, 0, 20 ),
        salt    => substr( $raw, 20 ),
    };
}

# The result does not depend on Perl's generator
srand(1);
my $first = add();
srand(1);
my $second = add();
isnt( $first->{uid},  $second->{uid},  'the suffix does not depend on rand' );
isnt( $first->{pwd},  $second->{pwd},  'the password does not depend on rand' );
isnt( $first->{salt}, $second->{salt}, 'the salt does not depend on rand' );
is_deeply( \@RAND_CALLERS, [], 'rand() is never called' );

# The stored value verifies against the password
is( length( $first->{salt} ), 8, 'the salt is 8 bytes long' );
is(
    $first->{digest},
    sha1( $first->{pwd} . $first->{salt} ),
    'the SSHA value matches the password'
);
is( $first->{outlook}, $first->{stored},
    'the Outlook account receives the same value' );

# Format over many draws: 4 blocks of 4, one or two of them holding one
# special character
my $plain   = qr/[A-HJKMNP-Za-hjkmnp-z2-9]/;
my $special = qr/[\@()\/:;!?]/;
my $draws   = 400;
my ( @bad, %specials, %block, %position );
for ( 1 .. $draws ) {
    my $account = add();
    my @blocks  = split /-/, $account->{pwd}, -1;
    my $count   = 0;
    push @bad, $account
      unless $account->{uid} =~ /^dwho_[a-z][0-9]{8}$/
      and @blocks == 4
      and !grep( !/^(?:$plain|$special){4}$/, @blocks )
      and !grep( /$special.*$special/,        @blocks )
      and $account->{digest} eq sha1( $account->{pwd} . $account->{salt} );
    for my $i ( 0 .. $#blocks ) {
        next unless $blocks[$i] =~ $special;
        $count++;
        $block{$i}++;
        $position{ $-[0] }++;
    }
    $specials{$count}++;
}
is_deeply( \@bad, [], 'every account has the expected format' );
is_deeply( [ sort keys %specials ], [ 1, 2 ], 'one or two special characters' );
ok(
    $specials{2} > $draws * 0.3 && $specials{2} < $draws * 0.7,
    'about half of the passwords have two special characters'
);
is( keys %block,    4, 'the special blocks are shuffled' );
is( keys %position, 4, 'the characters are shuffled inside a block' );
is_deeply( \@RAND_CALLERS, [], 'rand() is never called' );

clean_sessions();
done_testing();
