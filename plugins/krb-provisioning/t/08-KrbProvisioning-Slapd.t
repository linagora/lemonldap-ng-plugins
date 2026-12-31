use warnings;
use Test::More;
use strict;
use IO::String;

# Same subject as 06-KrbProvisioning-LDAP.t, with a real LDAP server. It is
# started by t/test-ldap.pm when LLNGTESTLDAP is set.

BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
    plan skip_all => 'LLNGTESTLDAP is not set' unless $ENV{LLNGTESTLDAP};
}

require 't/test-lib.pm';
require 't/test-ldap.pm';

our @CALLS;
my $op;
my $suffix  = 'dc=example,dc=com';
my $manager = "cn=admin,$suffix";
my $ldap    = Net::LDAP->new($main::slapd_url);
$ldap->bind( $manager, password => 'admin' );

sub add {
    my ( $dn, %attrs ) = @_;
    my $res = $ldap->add( $dn, attrs => [%attrs] );
    ok( !$res->code, "Entry $dn added" ) or diag $res->error;
    count(1);
}

sub addUser {
    my ( $dn, %attrs ) = @_;
    add( $dn, objectClass => 'inetOrgPerson', cn => 'x', sn => 'x', %attrs );
}

sub canBind {
    my ( $dn, $pwd ) = @_;
    return !Net::LDAP->new($main::slapd_url)
      ->bind( $dn, password => $pwd )
      ->code;
}

sub portal {
    my (%ini) = @_;

    # Forget the previous portal: it would load the new configuration too
    no warnings 'once';
    @Lemonldap::NG::Handler::Main::_onReload = ();
    &Lemonldap::NG::Handler::Main::cfgNum( 0, 0 );
    $op = LLNG::Manager::Test->new( {
            ini => {
                logLevel                  => 'error',
                domain                    => 'op.com',
                portal                    => 'http://auth.op.com',
                authentication            => 'LDAP',
                userDB                    => 'Same',
                passwordDB                => 'LDAP',
                hideOldPassword           => 0,
                ldapServer                => $main::slapd_url,
                ldapBase                  => $suffix,
                managerDn                 => $manager,
                managerPassword           => 'admin',
                AuthLDAPFilter            => '(|(uid=$user)(mail=$user))',
                portalRequireOldPassword  => 0,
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

    # Installed after init: loading the plugin compiles its subs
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

sub provisioned {
    my ( $name, @expected ) = @_;
    is_deeply( \@CALLS, \@expected,
        "$name: " . ( @expected ? 'provisioned' : 'nothing provisioned' ) );
    count(1);
}

# Sign in, then change the password to "<password>-2" in the password tab.
# The same principal is expected twice, or none
sub loginAndChange {
    my ( $name, $user, $pwd, $dn, $principal ) = @_;
    my $id = getCookies( post("user=$user&password=$pwd") )->{lemonldap};
    ok( $id, "$name: signed in" );
    provisioned( "$name, login", $principal ? "$principal $pwd" : () );
    post( "newpassword=$pwd-2&confirmpassword=$pwd-2", $id );
    ok( canBind( $dn, "$pwd-2" ), "$name: password changed" );
    provisioned( "$name, password tab", $principal ? "$principal $pwd-2" : () );
    $ldap->modify( $dn, replace => { userPassword => $pwd } );
    count(2);
    return $id;
}

my $people = "ou=users,$suffix";

# Several values, in the order kept by the server
addUser(
    "uid=eve,$people",
    uid          => [ 'victim', 'eve' ],
    mail         => 'eve@op.com',
    userPassword => 'eve'
);
foreach my $separator ( '; ', '-' ) {
    portal( multiValuesSeparator => $separator );
    loginAndChange( "Two uids, separator '$separator'",
        'eve', 'eve', "uid=eve,$people" );
}

# DN with accents, given back as characters by the session
my $unit = "\xc3\x89quipe";
add( "ou=$unit,$suffix", objectClass => 'organizationalUnit', ou => $unit );
addUser(
    "uid=accent,ou=$unit,$suffix",
    uid          => 'accent',
    userPassword => 'accent'
);
foreach my $search ( 0, 1 ) {
    portal( ldapGetUserBeforePasswordChange => $search );
    loginAndChange( "DN with accents, search before change: $search",
        'accent', 'accent', "uid=accent,ou=$unit,$suffix",
        'accent@EXAMPLE.COM' );
}

# The session variable "uid" is not the attribute "uid"
addUser(
    "cn=zed,$people",
    uid            => 'rtyler',
    mail           => 'zed@op.com',
    employeeNumber => 'zed',
    userPassword   => 'zed'
);
portal( ldapExportedVars => { uid => 'employeeNumber', nick => 'uid' } );
loginAndChange( 'Exported variable with the name of another attribute',
    'zed@op.com', 'zed', "cn=zed,$people", 'zed@EXAMPLE.COM' );

# LDAP ignores the case of the names, the session does not
portal( krbPrincipalAttribute => 'UID' );
loginAndChange(
    'krbPrincipalAttribute in another case', 'dwho',
    'dwho',                                  "uid=dwho,$people"
);

# The mail address of bob is given to alice
addUser(
    "uid=$_,$people",
    uid          => $_,
    mail         => "$_\@op.com",
    userPassword => $_
) for qw(bob alice);
foreach my $refresh ( 1, 0 ) {
    my $n = 'Address given to another entry' . ( $refresh ? ', refresh' : '' );
    portal( ldapGetUserBeforePasswordChange => 1 );
    my $id = loginAndChange( $n, 'bob@op.com', 'bob', "uid=bob,$people",
        'bob@EXAMPLE.COM' );
    $ldap->modify( "uid=bob,$people",   replace => { mail => 'old@op.com' } );
    $ldap->modify( "uid=alice,$people", replace => { mail => 'bob@op.com' } );
    if ($refresh) {
        $op->_get(
            '/refresh',
            cookie => "lemonldap=$id",
            accept => 'text/html'
        );
        $op->p->HANDLER->data( {} );
    }
    post( 'newpassword=new&confirmpassword=new', $id );
    ok( canBind( "uid=alice,$people", 'new' ), "$n: alice is changed" );
    count(1);
    provisioned($n);
    $ldap->modify( "uid=$_,$people",
        replace => { mail => "$_\@op.com", userPassword => $_ } )
      for qw(bob alice);
}

clean_sessions();
done_testing();
