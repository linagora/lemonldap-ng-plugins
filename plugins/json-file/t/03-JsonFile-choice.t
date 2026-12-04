use strict;
use warnings;
use Test::More;
use IO::String;
use File::Temp qw(tempdir);

BEGIN {
    require 't/test-lib.pm';
}

# Auth::JsonFile must work when the portal userDB object is a wrapper
# (Choice, Combination) and not UserDB::JsonFile itself.

my $dir  = tempdir( CLEANUP => 1 );
my $file = "$dir/users.json";

open my $fh, '>', $file or die "$file: $!";
print $fh '{"users":{"alice":{"password":"secret","department":"IT"}}}';
close $fh;

# Without UserDB::JsonFile, Auth::JsonFile refuses every login. This must run
# first: the passwords are shared by all portals of this process.
{
    my $client = LLNG::Manager::Test->new( {
            ini => {
                logLevel          => 'error',
                jsonFileUserPath  => $file,
                authentication    => 'Choice',
                userDB            => 'Same',
                passwordDB        => 'Choice',
                authChoiceParam   => 'test',
                authChoiceModules => { JSON => 'JsonFile;Demo;Null;;;{}' },
            }
        }
    );
    my $query = 'user=alice&password=secret&test=JSON';
    my $res   = $client->_post(
        '/',
        IO::String->new($query),
        length => length($query),
        accept => 'application/json',
    );
    expectReject( $res, 401, 5 );
}

my %configs = (
    'Choice, userDB=Same' => {
        authentication    => 'Choice',
        userDB            => 'Same',
        passwordDB        => 'Choice',
        authChoiceParam   => 'test',
        authChoiceModules => { JSON => 'JsonFile;JsonFile;Null;;;{}' },
    },
    'Choice, userDB=Choice' => {
        authentication    => 'Choice',
        userDB            => 'Choice',
        passwordDB        => 'Choice',
        authChoiceParam   => 'test',
        authChoiceModules => { JSON => 'JsonFile;JsonFile;Null;;;{}' },
    },
    'Combination' => {
        authentication => 'Combination',
        userDB         => 'Same',
        combination    => '[J]',
        combModules    => { J => { for => 0, type => 'JsonFile' } },
    },
);

for my $name ( sort keys %configs ) {
    my $client = LLNG::Manager::Test->new( {
            ini => {
                logLevel         => 'error',
                jsonFileUserPath => $file,
                %{ $configs{$name} },
            }
        }
    );

    my $choice = $configs{$name}->{authChoiceModules} ? '&test=JSON' : '';

    # Wrong password
    my $query = "user=alice&password=bad$choice";
    my $res   = $client->_post(
        '/',
        IO::String->new($query),
        length => length($query),
        accept => 'application/json',
    );
    expectReject( $res, 401, 5 );

    # Right password
    $query = "user=alice&password=secret$choice";
    $res   = $client->_post(
        '/',
        IO::String->new($query),
        length => length($query),
        accept => 'text/html',
    );
    my $id      = expectCookie($res);
    my $session = $client->p->getApacheSession( $id, kind => q{SSO} )->data;
    is( $session->{uid},        'alice', "$name: uid set" );
    is( $session->{department}, 'IT',    "$name: attribute exported" );
    $client->logout($id);
}

clean_sessions();
done_testing();
