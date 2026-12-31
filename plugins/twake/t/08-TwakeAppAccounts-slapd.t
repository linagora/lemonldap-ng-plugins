use strict;
use warnings;
use Test::More;
use IO::String;
use JSON qw(to_json);
use Time::HiRes qw(sleep);

# The account limit on a real directory, with parallel processes. Run it with
# LLNGTESTLDAP=1, like the LDAP tests of LLNG.
BEGIN {
    plan skip_all => 'LLNGTESTLDAP is not set' unless $ENV{LLNGTESTLDAP};
    require 't/test-lib.pm';
    require 't/test-ldap.pm';

    # Not set by the first releases of LLNG 2.0
    $main::slapd_url //= 'ldap://127.0.0.1:19389/';
}

my $client = LLNG::Manager::Test->new( {
        ini => {
            logLevel           => 'error',
            domain             => 'example.com',
            portal             => 'http://auth.example.com/',
            authentication     => 'LDAP',
            userDB             => 'Same',
            ldapServer         => $main::slapd_url,
            ldapBase           => 'ou=users,dc=example,dc=com',
            managerDn          => 'cn=admin,dc=example,dc=com',
            managerPassword    => 'admin',
            ldapExportedVars   =>
              { uid => 'uid', cn => 'cn', sn => 'sn', mail => 'mail' },
            customPlugins      => '::Plugins::TwakeAppAccounts',
            twakeAppLdapBranch => 'ou=accounts,dc=example,dc=com',
            portalUserAttr     => 'uid',
        }
    }
);
my $plugin = $client->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'};

my $ldap = Net::LDAP->new($main::slapd_url) or die $@;
$ldap->bind( 'cn=admin,dc=example,dc=com', password => 'admin' );
$ldap->add( 'ou=accounts,dc=example,dc=com',
    attrs => [ objectClass => ['organizationalUnit'], ou => 'accounts' ] );

my $query = 'user=dwho&password=dwho';
my $id    = expectCookie(
    $client->_post(
        '/',
        IO::String->new($query),
        length => length($query),
        accept => 'text/html',
    )
);
my ($token) = $client->_get(
    '/deviceaccounts',
    accept => 'text/html',
    cookie => "lemonldap=$id",
)->[2]->[0] =~ /id="token" value="([^"]+)"/;

sub post {
    my ( $path, %content ) = @_;
    my $body = to_json( { %content, token => $token } );
    return $client->_post(
        "/deviceaccounts/$path",
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        cookie => "lemonldap=$id",
    );
}

sub accounts {
    return map { $_->get_value('uid') } $ldap->search(
        base   => 'ou=accounts,dc=example,dc=com',
        filter => '(uid=dwho_*)',
    )->entries;
}

sub passwords {
    my ($entry) = $ldap->search(
        base   => 'ou=accounts,dc=example,dc=com',
        filter => '(uid=dwho@badwolf.org)',
    )->entries;
    return $entry ? $entry->get_value('userPassword') : ();
}

is( post( 'add', name => "account $_" )->[0], 200, "account $_ is created" )
  for 1 .. 4;

# Run one request per process, all at the same time
sub parallel {
    my (@requests) = @_;
    my ( @pids, @out );
    my $start = Time::HiRes::time() + 0.3;
    for my $request (@requests) {
        pipe( my $in, my $out ) or die $!;
        my $pid = fork // die $!;
        unless ($pid) {
            $plugin->ldap( $plugin->newLdap );
            $plugin->bind;
            sleep( $start - Time::HiRes::time() )
              if $start > Time::HiRes::time();
            syswrite $out, post(@$request)->[0];
            require POSIX;
            POSIX::_exit(0);
        }
        push @pids, $pid;
        push @out,  $in;
    }
    waitpid $_, 0 foreach @pids;
    return map { sysread $_, my $s, 3; $s } @out;
}

sub account_passwords {
    return map { $_->get_value('userPassword') } $ldap->search(
        base   => 'ou=accounts,dc=example,dc=com',
        filter => '(uid=dwho_*)',
    )->entries;
}

# First accounts created at the same time, then deleted at the same time: the
# Outlook entry always has the passwords of the accounts, and only them
for my $round ( 1 .. 8 ) {
    $ldap->delete( $_->dn ) foreach $ldap->search(
        base   => 'ou=accounts,dc=example,dc=com',
        filter => '(mail=dwho@badwolf.org)',
    )->entries;

    my @status = parallel( map { [ 'add', name => "first $_" ] } 1 .. 4 );
    is_deeply( \@status, [ (200) x 4 ], "first accounts $round: accepted" );
    is_deeply(
        [ sort( passwords() ) ],
        [ sort( account_passwords() ) ],
        '... with their passwords'
    );

    my @uids = accounts();
    @status = parallel( map { [ 'del', uid => $_ ] } @uids[ 0 .. 2 ] );
    is_deeply( \@status, [ (200) x 3 ], '... three are deleted' );
    is( scalar( accounts() ), 1, '... really' );
    is_deeply(
        [ sort( passwords() ) ],
        [ sort( account_passwords() ) ],
        '... as well as their passwords'
    );
}
is( post( 'add', name => 'other' )->[0], 200, 'back to 4 accounts' )
  for 1 .. 3;

my $requests = 10;
for my $round ( 1 .. 5 ) {
    my ( @pids, @out );
    my $start = Time::HiRes::time() + 1;
    for ( 1 .. $requests ) {
        pipe( my $in, my $out ) or die $!;
        my $pid = fork // die $!;
        unless ($pid) {

            # Each worker has its own connection, and all start together
            $plugin->ldap( $plugin->newLdap );
            sleep( $start - Time::HiRes::time() )
              if $start > Time::HiRes::time();
            syswrite $out, post( 'add', name => 'parallel' )->[0];
            require POSIX;
            POSIX::_exit(0);
        }
        push @pids, $pid;
        push @out,  $in;
    }
    waitpid $_, 0 foreach @pids;
    my @status = map { sysread $_, my $s, 3; $s } @out;
    my $ok     = grep { $_ == 200 } @status;
    note "round $round: @status";
    is( ( grep { $_ == 200 or $_ == 400 } @status ),
        $requests, "round $round: $requests answers" );
    ok( $ok <= 1, "... at most one is accepted ($ok)" );
    my @accounts = accounts();
    is( scalar @accounts, 4 + $ok, '... and its entry is the only new one' );
    my @passwords = passwords();
    is( scalar @passwords, 4 + $ok, '... as well as its password' );

    # Back to 4 accounts
    if ($ok) {
        is( post( 'del', uid => $accounts[-1] )->[0],
            200, '... it can be deleted' );
    }
}
is( post( 'add', name => 'last' )->[0], 200, 'the user can still add one' );
is( post( 'add', name => 'last' )->[0], 400, '... and only one' );

clean_sessions();
done_testing();
