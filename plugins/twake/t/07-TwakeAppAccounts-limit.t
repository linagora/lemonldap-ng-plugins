use strict;
use warnings;
use Test::More;
use IO::String;
use JSON qw(to_json);

BEGIN { require 't/test-lib.pm'; }

# A directory in memory. It can run a request inside another one, between the
# count of the accounts and the write of the new entry, and make operations fail
{

    package t::Mesg;
    sub new { my ( $class, %args ) = @_; return bless {%args}, $class }
    sub code    { return $_[0]->{code} || 0 }
    sub error   { return $_[0]->{error} || '' }
    sub entries { return @{ $_[0]->{entries} || [] } }
    sub count   { return scalar( my @e = $_[0]->entries ) }

    package t::Entry;
    sub new       { my ( $class, $data ) = @_; return bless {%$data}, $class }

    sub get_value {
        my $value = $_[0]->{ $_[1] };
        return unless defined $value;
        return $value unless ref $value;
        return wantarray ? @$value : $value->[0];
    }

    package t::Ldap;
    our ( %DIT, $BEFORE_ADD, %FAIL, $FOREVER, %BEFORE, $MODIFIES );
    sub new      { return bless {}, shift }
    sub root_dse { return 1 }
    sub bind     { return t::Mesg->new }

    sub failure {
        my ($op) = @_;

        # A number: only this call fails. A code: the next ones fail with it
        if ( ref $FAIL{$op} ) {
            my $code = shift @{ $FAIL{$op} } or return;
            push @{ $FAIL{$op} }, $code if $FOREVER;
            return t::Mesg->new( code => $code, error => "refused $op" );
        }
        return t::Mesg->new( code => 53, error => "refused $op" )
          if $FAIL{$op} and !--$FAIL{$op};
        return;
    }

    sub search {
        my ( $self, %args ) = @_;
        if ( my $mesg = failure('search') ) { return $mesg }
        return t::Mesg->new( entries =>
              [ map { t::Entry->new($_) } grep { $_ } $DIT{ $args{base} } ] )
          if ( $args{scope} // '' ) eq 'base';
        my ( $key, $value ) = $args{filter} =~ /^\((\w+)=(.*)\)$/ or die;
        return t::Mesg->new( entries => [
                map  { t::Entry->new($_) }
                grep { ( $_->{$key} // '' ) eq $value } values %DIT
            ]
        );
    }

    sub add {
        my ( $self, $dn, %args ) = @_;
        if ( my $sub = $BEFORE_ADD ) { $sub->() }
        return t::Mesg->new( code => 68, error => 'exists' ) if $DIT{$dn};
        $DIT{$dn} = { @{ $args{attrs} } };
        return t::Mesg->new;
    }

    sub modify {
        my ( $self, $dn, %args ) = @_;
        $MODIFIES++;
        if ( my $sub = delete $BEFORE{modify} ) { $sub->() }
        if ( my $mesg = failure('modify') ) { return $mesg }
        my $entry = $DIT{$dn} or return t::Mesg->new( code => 32 );
        my $pwds  = $entry->{userPassword} // [];
        $pwds = [$pwds] unless ref $pwds;
        if ( my $add = $args{add} ) {
            $pwds = [ @$pwds, $add->{userPassword} ];
        }
        if ( my $del = $args{delete} ) {
            my @left = grep { $_ ne $del->{userPassword} } @$pwds;
            return t::Mesg->new( code => 16 ) if @left == @$pwds;
            $pwds = \@left;
        }
        $entry->{userPassword} = $pwds;
        return t::Mesg->new;
    }

    sub delete {
        my ( $self, $dn ) = @_;
        if ( my $sub = delete $BEFORE{delete} ) { $sub->($dn) }
        if ( my $mesg = failure('delete') ) { return $mesg }
        delete $DIT{$dn} or return t::Mesg->new( code => 32 );
        return t::Mesg->new;
    }
}

# Errors logged by the plugin
our @ERRORS;
{

    package t::Logger;
    sub new { return bless {}, shift }
    sub error { push @main::ERRORS, $_[1] }
    sub AUTOLOAD { return 1 }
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
my $plugin = $client->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::TwakeAppAccounts'};
$plugin->ldap( t::Ldap->new );
$plugin->{logger} = t::Logger->new;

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

sub add {
    my (%args) = @_;
    my $body = to_json( {
            name => 'test',
            ( $args{api} ? ( user => 'dwho' ) : ( token => $token ) )
        }
    );
    return $client->_post(
        '/deviceaccounts/add',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        (
            $args{api}
            ? ( custom => { HTTP_AUTHORIZATION => 'secret' } )
            : ( cookie => "lemonldap=$id" )
        ),
    );
}

# Directory with $n accounts
sub reset_dit {
    my ($n) = @_;
    my $base = 'ou=accounts,dc=example,dc=com';
    %t::Ldap::DIT = map {
        ( "uid=dwho_acc$_,$base" =>
              { uid => "dwho_acc$_", mail => 'dwho@badwolf.org' } )
    } 1 .. $n;
    $t::Ldap::DIT{"uid=dwho\@badwolf.org,$base"} =
      { uid => 'dwho@badwolf.org', mail => 'dwho@badwolf.org' };
    $t::Ldap::BEFORE_ADD = undef;
    %t::Ldap::FAIL       = ();
    $t::Ldap::FOREVER    = 0;
    $t::Ldap::MODIFIES   = 0;
    %t::Ldap::BEFORE     = ();
    @ERRORS              = ();
}

sub accounts {
    return scalar grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;
}

# One request at a time
reset_dit(4);
is( add()->[0], 200, 'the fifth account is accepted' );
my $res = add();
is( $res->[0], 400, 'the sixth one is refused' );
like( $res->[2]->[0], qr/Too many accounts/, '... because of the limit' );
is( accounts(), 5, 'the user has 5 accounts' );

# Ten requests at the same time: each one is stopped just before writing its
# entry, when it has already counted the accounts, until all are there
for my $n ( 0, 3, 4 ) {
    reset_dit($n);
    my @status;
    my $running = 1;
    $t::Ldap::BEFORE_ADD = sub {
        push @status, add()->[0] if $running++ < 10;
    };
    push @status, add()->[0];
    is( scalar @status, 10, "10 parallel requests with $n accounts" );
    my $ok = grep { $_ == 200 } @status;
    ok( $n + $ok <= 5, "... $ok accepted: never more than the limit" );
    is( accounts(), $n + $ok, '... the refused ones are not kept' );
    is( ( grep { $_ == 400 } @status ),
        10 - $ok, '... the others are told that there are too many accounts' );

    # Nothing is left behind
    $t::Ldap::BEFORE_ADD = undef;
    add() for 1 .. 5;
    is( accounts(), 5, '... and the user can still reach the limit' );
}

# If the accounts can't be counted again, the new one is not kept
reset_dit(1);
$t::Ldap::FAIL{search} = 2;
$res = add();
is( $res->[0], 500, 'unable to count again: refused' );
is( accounts(), 1, '... and the entry is deleted' );

# The entry of a refused request can't be deleted
reset_dit(4);
{
    my $nested;
    $t::Ldap::BEFORE_ADD = sub { add() unless $nested++ };
    $t::Ldap::FAIL{delete} = 1;
}
$res = add();
is( $res->[0], 400, 'unable to delete the entry: refused all the same' );
is( scalar( grep { /unable to delete the refused account/ } @ERRORS ),
    1, '... and logged' );

# The token API is not limited
reset_dit(5);
is( add( api => 1 )->[0], 200, 'the token API is not limited' );
is( accounts(), 6, '... and its account is kept' );

# Passwords of the Outlook entry, and of the accounts
my $outlook = 'uid=dwho@badwolf.org,ou=accounts,dc=example,dc=com';

sub in_outlook {
    my $pwds = ( $t::Ldap::DIT{$outlook} || {} )->{userPassword} // [];
    return [ sort ref $pwds ? @$pwds : $pwds ];
}

sub of_accounts {
    return [
        sort map { $_->{userPassword} }
        grep     { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT
    ];
}

sub del {
    my ($uid) = @_;
    my $body = to_json( { uid => $uid, token => $token } );
    return $client->_post(
        '/deviceaccounts/del',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        cookie => "lemonldap=$id",
    );
}

# First accounts created at the same time: the Outlook entry of the nested
# request is written just before the one of the other
reset_dit(0);
delete $t::Ldap::DIT{$outlook};
{
    my $calls = 0;
    $t::Ldap::BEFORE_ADD = sub {
        is( add()->[0], 200, 'the nested request is accepted' )
          if ++$calls == 2;
    };
}
is( add()->[0], 200, 'the first one too' );
is( scalar @{ in_outlook() }, 2, 'the Outlook entry has both passwords' );
is_deeply( in_outlook(), of_accounts(), '... the ones of the accounts' );

# A temporary failure on the Outlook entry
reset_dit(0);
$t::Ldap::FAIL{modify} = [ 51, 16, 20 ];
is( add()->[0], 200, 'temporary failure: the account is created' );
is_deeply( in_outlook(), of_accounts(), '... and is in the Outlook entry' );
is_deeply( \@ERRORS, [], '... without error' );

# A lasting one: the login by mail would not work
reset_dit(0);
$t::Ldap::FAIL{modify} = [53];
$t::Ldap::FOREVER = 1;
is( add()->[0],  500, 'lasting failure: the account is refused' );
is( accounts(),  0,   '... and not kept' );
is( scalar( grep { /LDAP Modify error \(Outlook account\) 53/ } @ERRORS ),
    1, '... and the failure is logged' );
is( $t::Ldap::MODIFIES, 1, '... without useless tries' );

# "Value exists" is not enough to say that the password is there
reset_dit(0);
$t::Ldap::FAIL{modify} = [20];
$t::Ldap::FOREVER = 1;
is( add()->[0], 500, 'the password is never added: the account is refused' );
is( accounts(), 0, '... and not kept' );

# The account is deleted before its password is in the Outlook entry
reset_dit(0);
$t::Ldap::BEFORE{modify} = sub {
    my ($uid) =
      map { $_->{uid} } grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;
    is( del($uid)->[0], 200, 'an account being created is deleted' );
};
$res = add();
is( $res->[0], 409, '... the creation returns an error' );
like( $res->[2]->[0], qr/deleted by another request/, '... that tells why' );
is( accounts(), 0, '... there is no account' );
is_deeply( in_outlook(), [], '... and no password in the Outlook entry' );

# The same, but the password is added, and the account still seen, just before
# its deletion
reset_dit(0);
add();
{
    my ($uid) =
      map { $_->{uid} } grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;
    my $pwds = delete $t::Ldap::DIT{$outlook}->{userPassword};
    $t::Ldap::BEFORE{delete} =
      sub { $t::Ldap::DIT{$outlook}->{userPassword} = $pwds };
    is( del($uid)->[0], 200, 'password added during the deletion: deleted' );
    is( accounts(), 0, '... really' );
    is_deeply( in_outlook(), [], '... and no password in the Outlook entry' );
}

# Deletion. 16 is what OpenLDAP returns when parallel changes collide, although
# the password is still there
for my $code ( 16, 20, 51, 53 ) {
    reset_dit(0);
    add() for 1 .. 2;
    my ($uid) =
      map { $_->{uid} } grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;

    $t::Ldap::FAIL{modify} = [$code];
    $t::Ldap::FOREVER = 1;
    is( del($uid)->[0], 500, "lasting error $code: the deletion is refused" );
    is( accounts(), 2, '... and the account is kept' );
    is( scalar( grep { /LDAP Delete error \(Outlook\) $code/ } @ERRORS ),
        1, '... and the failure is logged' );
    next if $code == 53;

    $t::Ldap::FAIL{modify} = [ $code, $code ];
    $t::Ldap::FOREVER = 0;
    is( del($uid)->[0], 200, "temporary error $code: the account is deleted" );
    is( accounts(), 1, '... really' );
    is_deeply( in_outlook(), of_accounts(),
        '... and its password is not in the Outlook entry any more' );
}

# The password is already out of the Outlook entry, or there is no such entry
for my $what (qw(password entry)) {
    reset_dit(0);
    add();
    my ($uid) =
      map { $_->{uid} } grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;
    $what eq 'entry'
      ? delete $t::Ldap::DIT{$outlook}
      : ( $t::Ldap::DIT{$outlook}->{userPassword} = [] );
    is( del($uid)->[0], 200, "no $what to clean: the account is deleted" );
    is( accounts(), 0, '... really' );
}

# The entry to delete can't be read
reset_dit(0);
add();
{
    my ($uid) =
      map { $_->{uid} } grep { $_->{uid} =~ /^dwho_/ } values %t::Ldap::DIT;
    $t::Ldap::FAIL{search} = 2;
    is( del($uid)->[0], 500, 'unable to read the entry: error' );
    is( accounts(), 1, '... and the account is kept' );
}

clean_sessions();
done_testing();
