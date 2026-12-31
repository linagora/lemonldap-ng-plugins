use strict;
use warnings;
use Test::More;
use IO::String;
use JSON qw(to_json);

BEGIN { require 't/test-lib.pm'; }

# A recording LDAP: the user has one account
{

    package t::Mesg;
    sub new     { my ( $class, @entries ) = @_; return bless [@entries], $class }
    sub code    { return 0 }
    sub error   { return '' }
    sub entries { return @{ $_[0] } }
    sub count   { return scalar @{ $_[0] } }

    package t::Entry;
    sub new       { my ( $class, %args ) = @_; return bless {%args}, $class }
    sub get_value { return $_[0]->{ $_[1] } }

    package t::Ldap;
    our @CHANGES;
    sub new      { return bless {}, shift }
    sub root_dse { return 1 }
    sub bind     { return t::Mesg->new }

    sub search {
        return t::Mesg->new( t::Entry->new(
                uid          => 'dwho_acc1',
                userPassword => '{SSHA}hash'
            )
        );
    }
    sub add    { push @CHANGES, "add $_[1]";    return t::Mesg->new }
    sub modify { push @CHANGES, "modify $_[1]"; return t::Mesg->new }
    sub delete { push @CHANGES, "delete $_[1]"; return t::Mesg->new }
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
            twakeAdminTokens   => 'secret',
            portalUserAttr     => 'uid',
        }
    }
);
$client->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'}
  ->ldap( t::Ldap->new );

sub login {
    my ($user) = @_;
    my $query = "user=$user&password=$user";
    return expectCookie(
        $client->_post(
            '/',
            IO::String->new($query),
            length => length($query),
            accept => 'text/html',
        )
    );
}

sub page_token {
    my ($id) = @_;
    my $res = $client->_get(
        '/deviceaccounts',
        accept => 'text/html',
        cookie => "lemonldap=$id",
    );
    my ($token) = $res->[2]->[0] =~ /id="token" value="([^"]*)"/;
    return $token;
}

sub post {
    my ( $path, $id, $content, %args ) = @_;
    @t::Ldap::CHANGES = ();
    my $body = to_json($content);
    return $client->_post(
        "/deviceaccounts/$path",
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        ( $id ? ( cookie => "lemonldap=$id" ) : () ),
        %args,
    );
}

my $id    = login('dwho');
my $token = page_token($id);
ok( $token, 'the page holds a token' );
my $other = page_token( login('rtyler') );
isnt( $other, $token, 'another session has another token' );

my %content = (
    add => { name => 'test' },
    del => { uid  => 'dwho_acc1' },
);
for my $path ( sort keys %content ) {
    my %refused = (
        'no token'                     => {},
        'an empty token'               => { token => '' },
        'a wrong token'                => { token => 'a' x 64 },
        'a non-scalar token'           => { token => [$token] },
        'the token of another session' => { token => $other },
        'a stamp of the portal'        => { token => $client->p->stamp },
    );
    for my $what ( sort keys %refused ) {
        my $res = post( $path, $id, { %{ $content{$path} }, %{ $refused{$what} } } );
        is( $res->[0], 403, "$path is refused with $what" );
        is_deeply( \@t::Ldap::CHANGES, [], '... and nothing is changed' );
    }

    # The words following the route are given to the method: they must not be
    # taken for the mark of a token API call
    my $res = post( "$path/1", $id, $content{$path} );
    is( $res->[0], 403, "$path/1 is refused without token" );
    is_deeply( \@t::Ldap::CHANGES, [], '... and nothing is changed' );

    # The page sends several requests with the same token
    for ( 1 .. 2 ) {
        $res = post( $path, $id, { %{ $content{$path} }, token => $token } );
        is( $res->[0], 200, "$path is accepted with the token of the page" );
        ok( scalar @t::Ldap::CHANGES, '... and the directory is changed' );
    }

    # The token API has its own authentication
    $res = post(
        $path, undef,
        { %{ $content{$path} }, user => 'dwho' },
        custom => { HTTP_AUTHORIZATION => 'secret' }
    );
    is( $res->[0], 200, "$path does not need the token of the page by API" );
    ok( scalar @t::Ldap::CHANGES, '... and the directory is changed' );
}

clean_sessions();
done_testing();
