use warnings;
use Test::More;
use strict;
use IO::String;

# LDAP changes the password of the DN kept in the session, or found during
# authentication, whatever the name of the user. Check that the key set is
# never the one of somebody else. The directory is simulated: only the network
# methods of the LDAP library are replaced.

BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
    plan skip_all => 'Net::LDAP and DBD::SQLite required'
      unless eval {
        require Net::LDAP::Entry;
        require DBI;
        require DBD::SQLite;
        1;
      };
}

# Loaded first: the methods below replace those of this library
BEGIN {
    require 't/test-lib.pm';
    require Lemonldap::NG::Portal::Lib::Net::LDAP;
}

our @CALLS;
our %DIR;

sub resetDirectory {
    %DIR = (
        'uid=bob,ou=people,dc=x' =>
          { uid => 'bob', mail => 'bob@corp.com', pwd => 'bob-main' },
        'uid=alice,ou=people,dc=x' =>
          { uid => 'alice', mail => 'alice@corp.com', pwd => 'alice-main' },
        'uid=bob,ou=partners,dc=x' =>
          { uid => 'bob', mail => 'bob@partner.com', pwd => 'bob-partner' },
    );
}

{

    package LdapResult;
    sub code    { $_[0]->{code} // 0 }
    sub error   { '' }
    sub count   { scalar @{ $_[0]->{entries} || [] } }
    sub entry   { $_[0]->{entries}->[ $_[1] ] }
    sub entries { @{ $_[0]->{entries} } }

    package Lemonldap::NG::Portal::Lib::Net::LDAP;
    no warnings 'redefine';

    sub new {
        my ( $class, $args ) = @_;
        return bless { portal => $args->{p}, conf => $args->{conf} }, $class;
    }
    sub DESTROY  { }
    sub root_dse { 1 }

    sub bind {
        my ( $self, $dn, %args ) = @_;
        my $ok = !$dn || $main::DIR{$dn}->{pwd} eq $args{password};
        return bless { code => $ok ? 0 : 49 }, 'LdapResult';
    }

    sub userBind {
        my ( $self, $req, $dn, %args ) = @_;
        return $self->bind( $dn, %args )->code ? 5 : 0;
    }

    sub search {
        my ( $self, %args ) = @_;
        my ( $key, $value ) = $args{filter} =~ /\((uid|mail)=([^)]*)\)/;
        ($key) = $value =~ /@/ ? 'mail' : 'uid';
        my @entries = map {
            my $entry = Net::LDAP::Entry->new($_);
            $entry->add( %{ $main::DIR{$_} } );
            $entry;
          }
          grep {
            my $v = $main::DIR{$_}->{$key};
            /\Q$args{base}\E$/
              && grep { lc $_ eq lc $value } ref $v ? @$v : $v;
          }
          sort keys %main::DIR;
        return bless { entries => \@entries }, 'LdapResult';
    }

    sub modify {
        my ( $self, $dn, %args ) = @_;
        $main::DIR{$dn}->{pwd} = $args{replace}->{userPassword};
        return bless {}, 'LdapResult';
    }
}

my $userdb = tempdb();
my $dbh    = DBI->connect("dbi:SQLite:dbname=$userdb");
$dbh->do('CREATE TABLE users (login text, password text, uid text)');
$dbh->do("INSERT INTO users VALUES ('bob', 'bob-sql', 'bob')");

my $op;

sub portal {
    my (%ini) = @_;
    no warnings 'once';
    @Lemonldap::NG::Handler::Main::_onReload = ();
    &Lemonldap::NG::Handler::Main::cfgNum( 0, 0 );
    resetDirectory();
    $op = LLNG::Manager::Test->new( {
            ini => {
                logLevel                  => 'error',
                domain                    => 'op.com',
                portal                    => 'http://auth.op.com',
                authentication            => 'LDAP',
                userDB                    => 'Same',
                passwordDB                => 'LDAP',
                hideOldPassword           => 0,
                ldapServer                => 'ldap://ldap.op.com',
                ldapBase                  => 'ou=people,dc=x',
                managerDn                 => 'cn=manager,dc=x',
                managerPassword           => 'manager',
                dbiAuthChain              => "dbi:SQLite:dbname=$userdb",
                dbiAuthUser               => '',
                dbiAuthPassword           => '',
                dbiAuthTable              => 'users',
                dbiAuthLoginCol           => 'login',
                dbiAuthPasswordCol        => 'password',
                dbiAuthPasswordHash       => '',
                dbiExportedVars           => { uid => 'uid' },
                customPlugins             => '::Plugins::KrbProvisioning',
                krbProvisioningActivation => 1,
                krbRealm                  => 'EXAMPLE.COM',
                krbAdminServer            => 'kdc.example.com',
                krbServicePrincipal       => 'lemonldap/admin@EXAMPLE.COM',
                krbKeytab                 => '/nonexistent/krb.keytab',
                %ini,
            }
        }
    );
    no warnings 'redefine';
    *Lemonldap::NG::Portal::Plugins::KrbProvisioning::_setKerberosPassword =
      sub { push @CALLS, "$_[1] $_[2]"; return 1; };
}

sub post {
    my ( $body, $id ) = @_;
    @CALLS = ();
    return $op->_post(
        '/', IO::String->new($body),
        length => length($body),
        accept => 'application/json',
        ( $id ? ( cookie => "lemonldap=$id" ) : () ),
    );
}

# Password change forced by the directory during authentication. LLNG 3.0 changes
# the password, then dies when it reads the entry again.
sub force {
    my $res = eval { post(@_) };
    die $@ if $@ and $@ !~ /Can't call method "getUser" on an undefined value/;
    return $res;
}

sub signIn {
    my ( $body, $name ) = @_;
    my $id = getCookies( post($body) )->{lemonldap};
    ok( $id, "$name: signed in" );
    count(1);
    return $id;
}

sub provisioned {
    my ( $name, @expected ) = @_;
    is_deeply( \@CALLS, \@expected,
        "$name: " . ( @expected ? 'provisioned' : 'nothing provisioned' ) );
    count(1);
}

# ===========================================================================
# 1. A single directory
# ===========================================================================
foreach my $required ( 0, 1 ) {
    my $n = 'Old password ' . ( $required ? 'required' : 'not required' );
    portal( portalRequireOldPassword => $required );

    my $id = signIn( 'user=alice@corp.com&password=alice-main', $n );
    provisioned( "$n, login by mail", 'alice@EXAMPLE.COM alice-main' );
    post( 'oldpassword=alice-main&newpassword=new-1&confirmpassword=new-1',
        $id );
    is( $DIR{'uid=alice,ou=people,dc=x'}->{pwd}, 'new-1', "$n: changed" );
    provisioned( "$n, password tab", 'alice@EXAMPLE.COM new-1' );

    # Forced change: the user is not authenticated
    force(  'user=alice&oldpassword=wrong&newpassword=new-2'
          . '&confirmpassword=new-2' );
    provisioned("$n, forced change, wrong old password");
    $DIR{'uid=alice,ou=people,dc=x'}->{pwd} = 'new-1';
    force(  'user=alice&oldpassword=new-1&newpassword=new-3'
          . '&confirmpassword=new-3' );
    is( $DIR{'uid=alice,ou=people,dc=x'}->{pwd},
        'new-3', "$n: forced change done" );
    provisioned("$n, forced change");
    signIn( 'user=alice&password=new-3', $n );
    provisioned( "$n, login after a forced change", 'alice@EXAMPLE.COM new-3' );
    count(2);
}

# The mail address used to sign in now belongs to alice. /refresh finds her
# entry, but keeps the DN of bob. If LLNG searches for the user before the
# change, it changes the password of alice, with or without /refresh.
sub refresh {
    my ( $id, %args ) = @_;
    $op->_get(
        '/refresh',
        cookie => "lemonldap=$id",
        accept => 'text/html',
        %args
    );

    # The handler keeps the previous session for some seconds
    $op->p->HANDLER->data( {} );
}

foreach my $case (
    [ 1, 0, 1, 'bob' ],
    [ 0, 0, 1, 'bob' ],
    [ 0, 1, 1, 'alice' ],
    [ 0, 1, 0, 'alice' ]
  )
{
    my ( $required, $search, $refresh, $changed ) = @$case;
    my $n =
        'Address given to another entry, old password '
      . ( $required ? 'required'               : 'not required' )
      . ( $search   ? ', search before change' : '' )
      . ( $refresh  ? ', refresh'              : '' );
    portal(
        portalRequireOldPassword        => $required,
        ldapGetUserBeforePasswordChange => $search
    );
    my $id = signIn( 'user=bob@corp.com&password=bob-main', $n );
    $DIR{'uid=bob,ou=people,dc=x'}->{mail}   = 'old@corp.com';
    $DIR{'uid=alice,ou=people,dc=x'}->{mail} = 'bob@corp.com';
    refresh($id) if $refresh;
    is(
        getSession($id)->data->{uid},
        $refresh ? 'alice' : 'bob',
        "$n: uid of the session"
    );
    post( 'oldpassword=bob-main&newpassword=new&confirmpassword=new', $id );
    is( $DIR{"uid=$changed,ou=people,dc=x"}->{pwd},
        'new', "$n: the password of $changed is changed" );
    count(2);
    provisioned($n);
}

# Several values: nothing tells which one is the name of the user. LLNG joins
# them with a separator that a principal name may contain.
foreach my $separator ( undef, '-', '.', '' ) {
    foreach my $uids ( [ 'alice', 'bob' ], [ 'bob', 'alice' ] ) {
        my $n = "uid: @$uids, separator " . ( $separator // 'by default' );
        portal(
            portalRequireOldPassword => 0,
            (
                defined $separator ? ( multiValuesSeparator => $separator ) : ()
            )
        );
        $DIR{'uid=bob,ou=people,dc=x'}->{uid} = $uids;
        my $id = signIn( 'user=bob@corp.com&password=bob-main', $n );
        provisioned("$n, login");
        ok( !getSession($id)->data->{_krbLogin}, "$n: nothing recorded" );
        count(1);
        post( 'newpassword=new&confirmpassword=new', $id );
        provisioned("$n, password tab");
    }
}

# The separator may be set for one module only
portal(
    authentication => 'Combination',
    passwordDB     => 'Null',
    combination    => '[Main]',
    combModules    => {
        Main => {
            for  => 0,
            type => 'LDAP',
            over => { multiValuesSeparator => '-' }
        }
    },
    krbProvisioningBackends => 'Main',
);
$DIR{'uid=bob,ou=people,dc=x'}->{uid} = [ 'alice', 'bob' ];
signIn( 'user=bob@corp.com&password=bob-main', 'Separator of a module' );
provisioned('Separator of a module');
portal(
    authentication    => 'Choice',
    passwordDB        => 'Null',
    authChoiceParam   => 'test',
    authChoiceModules =>
      { main => 'LDAP;LDAP;Null;;;{"multiValuesSeparator":"-"}' },
    krbProvisioningBackends => 'main',
);
$DIR{'uid=bob,ou=people,dc=x'}->{uid} = [ 'alice', 'bob' ];
signIn( 'user=bob@corp.com&password=bob-main&test=main',
    'Separator of a choice' );
provisioned('Separator of a choice');

# The second value appears after the login
{
    my $n = 'Second value found by /refresh';
    portal( portalRequireOldPassword => 0 );
    my $id = signIn( 'user=bob@corp.com&password=bob-main', $n );
    $DIR{'uid=bob,ou=people,dc=x'}->{uid} = [ 'bob', 'alice' ];
    refresh($id);
    post( 'newpassword=new&confirmpassword=new', $id );
    provisioned($n);
}

# Characters in the session, bytes in the entry
foreach my $search ( 0, 1 ) {
    my $n = "DN with accents, search before change: $search";
    portal(
        portalRequireOldPassword        => 0,
        ldapGetUserBeforePasswordChange => $search
    );
    my $dn = "uid=accent,ou=\xc3\x89quipe,ou=people,dc=x";
    $DIR{$dn} = { uid => 'accent', mail => 'a@corp.com', pwd => 'accent' };
    my $id = signIn( 'user=accent&password=accent', $n );
    provisioned( "$n, login", 'accent@EXAMPLE.COM accent' );
    post( 'newpassword=new&confirmpassword=new', $id );
    is( $DIR{$dn}->{pwd}, 'new', "$n: changed" );
    count(1);
    provisioned( "$n, password tab", 'accent@EXAMPLE.COM new' );
}

# The principal attribute has another name in LDAP
{
    my $n = 'Renamed attribute';
    portal(
        krbPrincipalAttribute => 'login',
        ldapExportedVars      => { login => 'uid' }
    );
    my $id = signIn( 'user=bob&password=bob-main', $n );
    provisioned( "$n, login", 'bob@EXAMPLE.COM bob-main' );
    post( 'oldpassword=bob-main&newpassword=new&confirmpassword=new', $id );
    provisioned( "$n, password tab", 'bob@EXAMPLE.COM new' );
}

# The variable "uid" holds another LDAP attribute, and "uid" has another name:
# the login and the password tab use the same value
{
    my $n = 'Exported variable with the name of another attribute';
    portal( ldapExportedVars => { uid => 'employeeNumber', nick => 'uid' } );
    $DIR{'uid=bob,ou=people,dc=x'}->{uid}            = 'alice';
    $DIR{'uid=bob,ou=people,dc=x'}->{employeeNumber} = 'e100';
    my $id = signIn( 'user=bob@corp.com&password=bob-main', $n );
    provisioned( "$n, login", 'e100@EXAMPLE.COM bob-main' );
    post( 'oldpassword=bob-main&newpassword=new&confirmpassword=new', $id );
    provisioned( "$n, password tab", 'e100@EXAMPLE.COM new' );
}

# LDAP ignores the case of the names, the session does not
{
    my $n = 'krbPrincipalAttribute in another case';
    portal( krbPrincipalAttribute => 'UID' );
    my $id = signIn( 'user=bob&password=bob-main', $n );
    provisioned("$n, login");
    post( 'oldpassword=bob-main&newpassword=new&confirmpassword=new', $id );
    provisioned("$n, password tab");
}

# ===========================================================================
# 2. Choice: /refresh rewrites the session with the entry and the choice of
#    the request, but keeps the DN
# ===========================================================================
{
    my $n = 'Partner session refreshed with the main choice';
    portal(
        authentication           => 'Choice',
        passwordDB               => 'Choice',
        portalRequireOldPassword => 1,
        krbProvisioningBackends  => 'main',
        authChoiceParam          => 'test',
        authChoiceModules        => {
            main    => 'LDAP;LDAP;LDAP;;;{"ldapBase":"ou=people,dc=x"}',
            partner => 'LDAP;LDAP;LDAP;;;{"ldapBase":"ou=partners,dc=x"}',
        },
    );
    my $id = signIn( 'user=bob&password=bob-partner&test=partner', $n );
    provisioned("$n, login");
    refresh( $id, query => 'test=main' );
    post( 'oldpassword=bob-partner&newpassword=new&confirmpassword=new', $id );
    is( $DIR{'uid=bob,ou=partners,dc=x'}->{pwd},
        'new', "$n: the partner entry is changed" );
    count(1);
    provisioned($n);
}

# ===========================================================================
# 3. Combination: Auth::LDAP reuses the DN found by a scheme that failed
# ===========================================================================
{
    my %combination = (
        authentication => 'Combination',
        passwordDB     => 'Null',
        combModules    => {
            Main => {
                for  => 0,
                type => 'LDAP',
                over => { ldapBase => 'ou=people,dc=x' }
            },
            Partner => {
                for  => 0,
                type => 'LDAP',
                over => { ldapBase => 'ou=partners,dc=x' }
            },
            Sql => { for => 0, type => 'DBI' },
        },
        krbProvisioningBackends => 'Main Sql',
    );
    portal( %combination,
        combination => '[Partner and Sql, Partner] or [Main, Sql]' );
    signIn( 'user=bob&password=bob-partner', 'DN of a failed scheme' );
    provisioned('DN of a failed scheme');

    # Without a DN left, or when the scheme does not use it
    portal( %combination, combination => '[Main, Sql]' );
    signIn( 'user=bob&password=bob-main', 'LDAP and other UserDB' );
    provisioned( 'LDAP and other UserDB', 'bob@EXAMPLE.COM bob-main' );
    foreach my $case (
        [ '[Partner] or [Main]', 'bob-main' ],
        [ '[Partner] or [Sql]',  'bob-sql' ]
      )
    {
        my ( $expr, $pwd ) = @$case;
        portal( %combination, combination => $expr );
        signIn( "user=bob&password=$pwd", $expr );
        provisioned( $expr, "bob\@EXAMPLE.COM $pwd" );
        signIn( 'user=bob&password=bob-partner', "$expr, partner" );
        provisioned("$expr, partner");
    }
}

clean_sessions();
done_testing();
