use warnings;
use Test::More;
use strict;
use IO::String;

# With Choice or Combination, two directories may hold an account with the same
# uid. Only the backends listed in krbProvisioningBackends provision, at login
# only: after a password change, nothing tells for sure whose password it is.
# All the requests below go through a real portal.

BEGIN {
    plan skip_all =>
      'Authen::Krb5::Admin required (Debian: libauthen-krb5-admin-perl)'
      unless eval { require Authen::Krb5::Admin; 1 };
    plan skip_all => 'DBD::SQLite required'
      unless eval { require DBI; require DBD::SQLite; 1 };
}

require 't/test-lib.pm';
require 't/TestStdLogger.pm';
my $hasMail = eval { require 't/smtp.pm'; 1 };

use Lemonldap::NG::Portal::Main::Constants qw(PE_DONE PE_PASSWORD_OK);

our @CALLS;
our @LOGS;

my $userdb = tempdb();
my $dbh    = DBI->connect("dbi:SQLite:dbname=$userdb");
foreach my $table (qw(main partner)) {
    $dbh->do( "CREATE TABLE $table "
          . '(login text, password text, uid text, mail text)' );
    $dbh->do( "INSERT INTO $table VALUES "
          . "('jdoe', '$table-pwd', 'jdoe', 'jdoe\@op.com')" );
    $dbh->do("INSERT INTO $table VALUES ('both', 'same-pwd', 'both', '')");
}
$dbh->do("INSERT INTO main VALUES ('john', 'john-pwd', 'jsmith', '')");

# In the partner directory, this login has the uid of someone else
$dbh->do("INSERT INTO partner VALUES ('john', 'other-pwd', 'jdoe', '')");

{
    no warnings 'redefine', 'once';
    *t::TestStdLogger::logprint = sub {
        my ( $level, $message ) = @_;
        push @LOGS, "[$level] $message";
    };
}

my %combination = (
    authentication => 'Combination',
    passwordDB     => 'Combination',
    combination    => '[Partner] or [Main]',
    combModules    => {
        Main => {
            for  => 0,
            type => 'DBI',
            over => { dbiAuthTable => 'main' }
        },
        Partner => {
            for  => 0,
            type => 'DBI',
            over => { dbiAuthTable => 'partner' }
        },
    },
);
my %choice = (
    %combination,
    authentication    => 'Choice',
    passwordDB        => 'Choice',
    authChoiceParam   => 'test',
    authChoiceModules => {
        main    => 'DBI;DBI;DBI;;;{"dbiAuthTable":"main"}',
        partner => 'DBI;DBI;DBI;;;{"dbiAuthTable":"partner"}',
        cmb     => 'Combination;Combination;Combination',
    },
);

my $op;

# Since LLNG 3.0, the Choice modules no longer exist: a single service holds
# the modules of each choice, and Combination cannot contain Choice
my $isLlng3 = !eval { require Lemonldap::NG::Portal::Auth::Choice; 1 };

sub portal {
    my (%ini) = @_;

    # Forget the previous portal: it would load the new configuration too
    no warnings 'once';
    @Lemonldap::NG::Handler::Main::_onReload = ();
    &Lemonldap::NG::Handler::Main::cfgNum( 0, 0 );
    @LOGS = ();
    $op   = LLNG::Manager::Test->new( {
            ini => {
                logLevel                  => 'warn',
                logger                    => 't::TestStdLogger',
                domain                    => 'op.com',
                portal                    => 'http://auth.op.com',
                userDB                    => 'Same',
                portalRequireOldPassword  => 0,
                hideOldPassword           => 0,
                dbiAuthChain              => "dbi:SQLite:dbname=$userdb",
                dbiAuthUser               => '',
                dbiAuthPassword           => '',
                dbiAuthTable              => 'main',
                dbiAuthLoginCol           => 'login',
                dbiAuthPasswordCol        => 'password',
                dbiAuthPasswordHash       => '',
                dbiMailCol                => 'mail',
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

    # Installed after init: loading the plugin compiles its subs. The DBI
    # module is made to force a password change as Auth::LDAP does.
    no warnings 'redefine', 'once';
    *Lemonldap::NG::Portal::Plugins::KrbProvisioning::_setKerberosPassword =
      sub { push @CALLS, "$_[1] $_[2]"; return 1; };
    my $orig = Lemonldap::NG::Portal::Auth::DBI->can('authenticate');
    *Lemonldap::NG::Portal::Auth::DBI::authenticate = sub {
        my ( $self, $req ) = @_;
        return $orig->(@_) if $req->data->{password};
        my $db = $self->p->_passwordDB;
        $db = $db->password_modules->{ $req->data->{_authChoice} }
          if $db->can('password_modules');
        return $db->_modifyPassword( $req, 1 ) || PE_DONE;
      }
      unless $main::patched++;
    return $op;
}

sub post {
    my ( $body, $id, %args ) = @_;
    @CALLS = ();
    return $op->_post(
        delete $args{path} || '/',
        IO::String->new($body),
        length => length($body),
        accept => 'application/json',
        ( $id ? ( cookie => "lemonldap=$id" ) : () ),
        %args
    );
}

# Login; returns the session id
sub signIn {
    my ( $user, $pwd, $choice, $name ) = @_;
    my $res =
      post( "user=$user&password=$pwd" . ( $choice ? "&test=$choice" : '' ) );
    my $id = getCookies($res)->{lemonldap};
    ok( $id, "$name: $user is signed in" );
    count(1);
    return $id;
}

# Password change in the password tab, or forced during authentication
sub change {
    my ( $new, $name, %args ) = @_;
    my $body = "newpassword=$new&confirmpassword=$new";
    $body .= "&oldpassword=$args{old}" if $args{old};
    $body .= "&user=$args{user}"       if $args{user};
    $body .= "&test=$args{choice}"     if $args{choice};
    my $res = post( $body, $args{id} );
    is( JSON::from_json( $res->[2]->[0] )->{error},
        PE_PASSWORD_OK, "$name: password changed" );
    count(1);
}

sub provisioned {
    my ( $name, @expected ) = @_;
    is_deeply( \@CALLS, \@expected,
        "$name: " . ( @expected ? 'provisioned' : 'nothing provisioned' ) );
    count(1);
}

sub resetPasswords {
    $dbh->do("UPDATE $_ SET password='$_-pwd' WHERE login='jdoe'")
      foreach qw(main partner);
}

foreach my $type (qw(Choice Combination)) {
    my $isChoice = $type eq 'Choice';
    my %conf     = $isChoice ? %choice : %combination;
    my ( $main, $partner ) = $isChoice ? qw(main partner) : ();

    # =======================================================================
    # 1. The main backend is listed: it is the only one that provisions
    # =======================================================================
    foreach my $list ( $isChoice ? ( 'main', 'cmb, main' ) : ('Main') ) {
        my $n = "$type, list '$list'";
        resetPasswords();
        portal( %conf, krbProvisioningBackends => $list );
        ok( !( grep { /krbProvisioningBackends/ } @LOGS ), "$n: no complaint" );
        count(1);
        @LOGS = ();

        my $id = signIn( 'jdoe', 'main-pwd', $main, "$n, main" );
        provisioned( "$n, main login", 'jdoe@EXAMPLE.COM main-pwd' );
        change( 'main-2', "$n, main tab", id => $id );
        provisioned("$n, main tab");
        change(
            'main-3', "$n, main forced",
            user   => 'jdoe',
            old    => 'main-2',
            choice => $main
        ) if $isChoice;
        provisioned("$n, main forced") if $isChoice;
        signIn( 'jdoe', $isChoice ? 'main-3' : 'main-2',
            $main, "$n, new password" );
        provisioned( "$n, new password",
            'jdoe@EXAMPLE.COM ' . ( $isChoice ? 'main-3' : 'main-2' ) );

        signIn( 'john', 'john-pwd', $main, "$n, main" );
        provisioned( "$n, typed login is not the uid",
            'jsmith@EXAMPLE.COM john-pwd' );

        $id = signIn( 'jdoe', 'partner-pwd', $partner, "$n, partner" );
        provisioned("$n, partner login");
        change( 'partner-2', "$n, partner tab", id => $id );
        provisioned("$n, partner tab");
        change(
            'partner-3', "$n, partner forced",
            user   => 'jdoe',
            old    => 'partner-2',
            choice => $partner
        );
        provisioned("$n, partner forced");

        signIn( 'john', 'other-pwd', $partner, "$n, partner" );
        provisioned("$n, partner entry with the uid of another user");

        # A choice sent with a password change does not replace the session one
        if ($isChoice) {
            change(
                'x-1', "$n, partner tab with a choice",
                id     => $id,
                choice => 'main'
            );
            provisioned("$n, partner tab with a choice");
            change( 'x-2', "$n, partner tab again", id => $id );
            provisioned("$n, partner tab again");

            # /refresh takes the choice of the request too, and stores it
            $id = signIn( 'both', 'same-pwd', 'partner', $n );
            $op->_get(
                '/refresh',
                query  => 'test=main',
                cookie => "lemonldap=$id",
                accept => 'text/html'
            );
            $op->p->HANDLER->data( {} );
            change( 'same-pwd', "$n, tab after refresh", id => $id );
            provisioned("$n, tab after refresh");
        }
        ok( !( grep { /KrbProvisioning/ } @LOGS ),
            "$n: nothing logged for the logins of the other backend" )
          or diag explain \@LOGS;
        count(1);
    }

    # =======================================================================
    # 2. Empty or unknown list: nothing is provisioned, the portal works
    # =======================================================================
    foreach my $list ( undef, '', ' , ', 'nosuch', 'Combination' ) {
        my $n = "$type, list " . ( defined $list ? "'$list'" : 'undefined' );
        resetPasswords();
        portal( %conf,
            ( defined $list ? ( krbProvisioningBackends => $list ) : () ) );
        is( scalar( grep { /^\[error\].*krbProvisioningBackends/ } @LOGS ),
            1, "$n: one error at init" );
        @LOGS = ();
        count(1);
        my $id = signIn( 'jdoe', 'main-pwd', $main, $n );
        provisioned("$n, login");
        change( 'main-2', "$n, tab", id => $id );
        provisioned("$n, tab");
        ok(
            !( grep { /KrbProvisioning/ } @LOGS ),
            "$n: nothing logged at each login"
        );
        count(1);
    }
}

# ===========================================================================
# 3. Combination: forced change in the listed backend, "and" schemes, other
#    UserDB, scheme without password
# ===========================================================================
resetPasswords();
portal(
    %combination,
    combination             => '[Main] or [Partner]',
    krbProvisioningBackends => 'Main'
);
change( 'main-2', 'Main first, forced', user => 'jdoe', old => 'main-pwd' );
provisioned('Main first, forced');

foreach my $expr (
    '[Main and Partner, Main]',
    '[Main, Main] and [Partner, Main]',
    '[Partner, Main] and [Main, Main]'
  )
{
    portal(
        %combination,
        combination             => $expr,
        krbProvisioningBackends => 'Main'
    );
    signIn( 'both', 'same-pwd', undef, $expr );
    provisioned("$expr, one backend listed");
    portal(
        %combination,
        combination             => $expr,
        krbProvisioningBackends => 'Main Partner'
    );
    signIn( 'both', 'same-pwd', undef, $expr );
    provisioned( "$expr, both listed", 'both@EXAMPLE.COM same-pwd' );
}

# The UserDB gives the uid: it must be listed too
foreach my $list ( 'Main', 'Main Partner' ) {
    resetPasswords();
    portal(
        %combination,
        combination             => '[Main, Partner]',
        krbProvisioningBackends => $list
    );
    signIn( 'jdoe', 'main-pwd', undef, "Partner as UserDB, list '$list'" );
    provisioned( "Partner as UserDB, list '$list'",
        $list =~ / / ? 'jdoe@EXAMPLE.COM main-pwd' : () );
}

# The first scheme refuses the password, the next one does not need it
{
    my %slave = (
        slaveUserHeader => 'My-Test',
        combModules     => {
            %{ $combination{combModules} },
            Sl => { for => 1, type => 'Slave' }
        },
        krbProvisioningBackends => 'Main Sl',
    );
    my @header = ( custom => { HTTP_MY_TEST => 'jdoe' } );
    foreach
      my $expr ( '[Main] or [Sl, Main]', '[Main] or [Sl, Main] and [Sl, Main]' )
    {
        portal( %combination, %slave, combination => $expr );
        my $res = post( 'user=jdoe&password=wrong', undef, @header );
        ok( getCookies($res)->{lemonldap}, "$expr: signed in by the header" );
        count(1);
        provisioned("$expr, password not verified");
    }
    portal( %combination, %slave, combination => '[Sl and Main, Main]' );
    post( 'user=jdoe&password=main-pwd', undef, @header );
    provisioned( 'Header and password', 'jdoe@EXAMPLE.COM main-pwd' );
    post( 'user=jdoe&password=wrong', undef, @header );
    provisioned('Header and wrong password');
}

# ===========================================================================
# 4. A Combination in a choice, and Choice in a Combination: both names count
# ===========================================================================
foreach my $case ( [ {}, 'cmb' ],
    ( $isLlng3 ? () : [ { combination => '[Ch]' }, 'Ch' ] ) )
{
    my ( $ini, $outer ) = @$case;
    my $inChoice = $outer eq 'cmb';
    my $inner    = $inChoice ? 'Main' : 'main';
    my %conf     = (
        %combination,
        %choice, %$ini,
        ( $inChoice ? () : ( authentication => 'Combination' ) ),
        combModules => {
            %{ $combination{combModules} },
            ( $inChoice ? () : ( Ch => { for => 0, type => 'Choice' } ) )
        },
        authChoiceModules => {
            %{ $choice{authChoiceModules} },
            ( $inChoice ? () : ( cmb => 'Null;Null;Null' ) )
        },
        passwordDB => $inChoice ? 'Choice' : 'Combination',
    );
    my @choice = $inChoice ? (qw(cmb cmb)) : (qw(main partner));
    foreach my $list ( $outer, $inner, "$outer $inner" ) {
        resetPasswords();
        portal( %conf, krbProvisioningBackends => $list );
        my $id = signIn( 'jdoe', 'main-pwd', $choice[0], "Nested '$list'" );
        my $ok = $list =~ / /;
        provisioned( "Nested '$list', main",
            $ok ? 'jdoe@EXAMPLE.COM main-pwd' : () );
        change( 'main-2', "Nested '$list', main tab", id => $id );
        provisioned("Nested '$list', main tab");
        $id = signIn( 'jdoe', 'partner-pwd', $choice[1], "Nested '$list'" );
        provisioned("Nested '$list', partner");
        change( 'partner-2', "Nested '$list', partner tab", id => $id );
        provisioned("Nested '$list', partner tab");
    }
}

# With Choice in a Combination, the password module follows the choice of the
# request instead of the one of the session: nothing is provisioned then
unless ($isLlng3) {
    my %conf = (
        %combination,
        combination             => '[Ch]',
        combModules             => { Ch => { for => 0, type => 'Choice' } },
        authChoiceParam         => 'test',
        authChoiceModules       => { %{ $choice{authChoiceModules} } },
        krbProvisioningBackends => 'Ch main',
    );
    delete $conf{authChoiceModules}->{cmb};
    foreach my $old ( 0, 1 ) {
        my $n = 'Partner session, other choice sent, old password '
          . ( $old ? 'required' : 'not required' );
        portal( %conf, portalRequireOldPassword => $old );
        my $id = signIn( 'both', 'same-pwd', 'partner', $n );
        change(
            'same-pwd', $n,
            id     => $id,
            old    => 'same-pwd',
            choice => 'main'
        );
        provisioned($n);
    }
}

# ===========================================================================
# 5. Reset by mail
# ===========================================================================
SKIP: {
    skip 'Missing dependencies to send mails', 1
      unless $hasMail
      and eval { require Email::Sender::Simple; require GD::SecurityImage; 1 };

    # Ask for a mail, then follow its link
    my $resetByMail = sub {
        my ( $name, $choice, $lastChoice, $table, $linkChoice, $user ) = @_;
        resetPasswords();
        my $body = 'mail=' . ( $user || 'jdoe%40op.com' );
        my $res  = $op->_post(
            '/resetpwd', IO::String->new($body),
            ( $choice ? ( query => "test=$choice" ) : () ),
            length => length($body),
            accept => 'text/html',
        );
        my ($query) = mail() =~ m#/resetpwd\?([^"]*)"#;
        $query .= "&test=$linkChoice" if $linkChoice;
        $res = $op->_get( '/resetpwd', query => $query, accept => 'text/html' );
        my $pdata = getCookies($res)->{lemonldappdata};
        ( undef, undef, $body ) = expectForm( $res, '#', undef, 'token' );
        $body .= '&newpassword=reset-1&confirmpassword=reset-1';
        @CALLS = ();
        $op->_post(
            '/resetpwd', IO::String->new($body),
            ( $lastChoice ? ( query => "test=$lastChoice" ) : () ),
            length => length($body),
            accept => 'text/html',
            ( $pdata ? ( cookie => "lemonldappdata=$pdata" ) : () ),
        );
        is(
            $dbh->selectrow_array(
                "SELECT password FROM $table WHERE login='jdoe'"),
            ( $user ? "$table-pwd" : 'reset-1' ),
            "$name: password of $table"
        );
        count(1);
    };
    my @mail = ( portalDisplayResetPassword => 1, captcha_mail_enabled => 0 );

    # The last one sends a mail for a login, to the address of the entry
    portal(
        %choice, @mail,
        krbProvisioningBackends => 'main',
        authChoiceModules       => {
            %{ $choice{authChoiceModules} },
            login => 'DBI;DBI;DBI;;;'
              . '{"dbiAuthTable":"partner","dbiMailCol":"login"}'
        }
    );
    $resetByMail->( 'Mail, main', 'main', undef, 'main' );
    provisioned('Mail, main');
    $resetByMail->( 'Mail, partner', 'partner', undef, 'partner' );
    provisioned('Mail, partner');
    $resetByMail->( 'Mail, partner then main', 'partner', 'main', 'main' );
    provisioned('Mail, partner then main');
    $resetByMail->( 'Mail, main on the link', 'partner', undef, 'main',
        'main' );
    provisioned('Mail, main on the link');
    $resetByMail->( 'Mail for a login', 'login', undef, 'main', 'main',
        'jdoe' );
    provisioned('Mail for a login, main on the link');

    # No authentication there: Combination does not record the module
    portal( %combination, @mail, krbProvisioningBackends => 'Main Partner' );
    $resetByMail->( 'Mail, Combination', undef, undef, 'partner' );
    provisioned('Mail, Combination');

    portal( authentication => 'DBI', passwordDB => 'DBI', @mail );
    $resetByMail->( 'Mail, single backend', undef, undef, 'main' );
    provisioned( 'Mail, single backend', 'jdoe@EXAMPLE.COM reset-1' );
}

# ===========================================================================
# 6. The choice recorded at login is the one that verified the password,
#    wherever the request takes it from
# ===========================================================================
portal(
    %choice,
    krbProvisioningBackends => 'main',
    authChoiceModules       => {
        %{ $choice{authChoiceModules} },
        slave => 'Slave;DBI;DBI',
        cmb   => 'Null;Null;Null',
    },
    slaveUserHeader   => 'My-Test',
    restSessionServer => 1,
);
resetPasswords();
my $pdata = 'lemonldappdata=%7B%22_choice%22%3A%22';
foreach my $case (
    [ 'main in GET, partner in POST', '&test=partner', query => 'test=main' ],
    [ 'partner in GET, main in POST', '&test=main', query => 'test=partner' ],
    [ 'main then partner',               '&test=main&test=partner' ],
    [ 'partner then main',               '&test=partner&test=main' ],
    [ 'main in cookie, partner in POST', '&test=partner', 'main' ],
    [ 'partner in cookie, main in POST', '&test=main',    'partner' ],
    [ 'main in cookie',                  '',              'main' ],
    [ 'partner in cookie',               '',              'partner' ],
  )
{
    my ( $n, $param, @args ) = @$case;
    @args = ( cookie => $pdata . $args[0] . '%22%7D' ) if @args == 1;
    my $signedIn = 0;
    foreach my $table (qw(main partner)) {
        my $res = post( "user=jdoe&password=$table-pwd$param", undef, @args );
        my $ok  = getCookies($res)->{lemonldap} ? 1 : 0;
        $signedIn += $ok;
        provisioned( "$n, $table password",
            $ok && $table eq 'main' ? 'jdoe@EXAMPLE.COM main-pwd' : () );
    }
    is( $signedIn, 1, "$n: a single password is accepted" );
    count(1);
}

# A refresh does not verify any password
{
    my $id = signIn( 'jdoe', 'main-pwd', 'main', 'Refresh' );
    foreach my $pwd (qw(main-pwd wrong)) {
        my $res = post(
            "user=jdoe&password=$pwd&test=main",
            $id,
            path   => '/refresh',
            accept => 'text/html'
        );
        provisioned("Refresh with password $pwd");
    }
}

# The REST server takes the password from the request, whatever the module is
foreach my $case (
    [ main  => 'main-pwd', 'jdoe@EXAMPLE.COM main-pwd' ],
    [ main  => 'wrong' ],
    [ slave => 'wrong' ]
  )
{
    my ( $choice, $pwd, @expected ) = @$case;
    portal(
        %choice,
        authChoiceModules => {
            main  => $choice{authChoiceModules}->{main},
            slave => 'Slave;DBI;DBI'
        },
        krbProvisioningBackends => 'main slave',
        slaveUserHeader         => 'My-Test',
        restSessionServer       => 1,
    );

    # LLNG >= 2.24 wants a suffix
    my $rest =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::RESTServer'};
    my ($secret) = grep { $rest->_checkSecret($_) }
      map { $op->p->conf->{cipher}->encrypt($_) } time, time . ' REST';
    $secret =~ s/([^\w])/sprintf('%%%02X', ord $1)/ge;
    my $res = post(
        "user=jdoe&password=$pwd&test=$choice&secret=$secret", undef,
        path   => '/sessions/global/' . ( 'a' x 64 ),
        query  => 'auth',
        custom => { HTTP_MY_TEST => 'jdoe' }
    );
    is(
        $res->[0],
        $pwd eq 'wrong' && $choice eq 'main' ? 401 : 200,
        "REST, $choice, password $pwd"
    ) or diag explain $res;
    count(1);
    provisioned( "REST, $choice, password $pwd", @expected );
}

my $plugin =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::KrbProvisioning'};

sub request {
    my (%args) = @_;
    return bless {%args}, 'Lemonldap::NG::Portal::Main::Request';
}

# With LLNG 3, the modules are the ones of the choice kept in data
if ($isLlng3) {
    foreach my $case (
        [ 'main',  'main',  1 ],
        [ 'slave', 'main',  0 ],
        [ 'main',  'slave', 0 ],
        [ undef,   'main',  0 ],
        [ '',      '',      0 ],
      )
    {
        my ( $used, $recorded, $expected ) = @$case;
        my $req = request( data => { _authChoice => $used } );
        is( $plugin->_choiceUsed( $req, $recorded ) ? 1 : 0,
            $expected,
            'Choice used: ' . ( $used // 'none' ) . ", recorded: '$recorded'" );
        count(1);
    }
}

# Lib::Choice keeps the first module even if it records another name after
else {
    my ( $auth, $user ) = map {
        $op->p->loadedModules->{"Lemonldap::NG::Portal::${_}::Choice"}->modules
    } qw(Auth UserDB);
    my $used = sub {
        my ( $first, $second ) = @_;
        my $req = request(
            data => {
                enabledMods0 => [ $auth->{$first} ],
                enabledMods1 => [ $user->{$second} ]
            }
        );
        return $plugin->_choiceUsed( $req, 'main' ) ? 1 : 0;
    };
    is( $used->(qw(main main)),  1, 'Both modules of the choice' );
    is( $used->(qw(slave main)), 0, 'Other authentication module' );
    is( $used->(qw(main slave)), 0, 'Other user module' );
    count(3);
}

# ===========================================================================
# 7. A single backend: the list is ignored, the uid is still used
# ===========================================================================
resetPasswords();
portal( authentication => 'DBI', krbProvisioningBackends => 'other' );
signIn( 'john', 'john-pwd', undef, 'Single backend' );
provisioned( 'Single backend', 'jsmith@EXAMPLE.COM john-pwd' );

# Choices declared but not selected: LLNG 2 ignores them, LLNG 3 uses them
foreach my $list ( '', 'main' ) {
    my $n = "Choices not selected, list '$list'";
    resetPasswords();
    portal(
        %choice,
        authentication          => 'DBI',
        userDB                  => 'DBI',
        passwordDB              => 'DBI',
        krbProvisioningBackends => $list
    );
    is(
        scalar( grep { /^\[error\].*krbProvisioningBackends/ } @LOGS ),
        $isLlng3 && !$list ? 1 : 0,
        "$n: errors at init"
    );
    count(1);
    my $id = signIn( 'jdoe', 'main-pwd', 'main', $n );
    provisioned( "$n, main",
        $isLlng3 && !$list ? () : 'jdoe@EXAMPLE.COM main-pwd' );
    change( 'main-2', "$n, main tab", id => $id );
    provisioned( "$n, main tab", $isLlng3 ? () : 'jdoe@EXAMPLE.COM main-2' );

    if ($isLlng3) {
        signIn( 'jdoe', 'partner-pwd', 'partner', $n );
        provisioned("$n, partner");
    }
}

# If the modules of the request cannot be found, nothing is provisioned
{
    resetPasswords();
    portal( authentication => 'DBI' );
    $plugin =
      $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::KrbProvisioning'};
    my $attempt = sub {
        my ( $name, $expected ) = @_;
        my $req = request(
            user        => 'jdoe',
            authResult  => 0,
            sessionInfo => {},
            data        => {
                password    => 'pwd',
                _authChoice => 'Default',
                dbientry    => { uid => 'jdoe' }
            },
        );
        delete $req->data->{_authChoice} if $name =~ /no choice/;
        @CALLS = @LOGS = ();
        $plugin->provision($req);
        provisioned( $name, $expected ? 'jdoe@EXAMPLE.COM pwd' : () );
        ok( $expected || !$req->data->{_krbSignIn}, "$name: no name to keep" );
        is(
            scalar( grep { /unable to find the \w+ module/ } @LOGS ),
            $expected ? 0 : 1,
            "$name: warnings"
        );
        count(2);
    };
    $attempt->( 'Known modules', 1 );
    $attempt->('LLNG 3, no choice') if $isLlng3;
    foreach my $type (qw(_authentication _userDB)) {
        no warnings 'redefine';
        no strict 'refs';
        local *{"Lemonldap::NG::Portal::Main::$type"} =
          sub { bless {}, 'UnknownModule' };
        $attempt->("$type: unknown structure");
    }
}

# A choice only for the password module: the backend may not be the user's one
portal( %choice, authentication => 'DBI' );
my $id = signIn( 'jdoe', 'main-pwd', 'main', 'Password module: Choice' );
@CALLS = ();
$op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::KrbProvisioning'}
  ->provisionAfterChange(
    bless(
        { data => {}, sessionInfo => { uid => 'jdoe' } },
        'Lemonldap::NG::Portal::Main::Request'
    ),
    'jdoe', 'new'
  );
provisioned('Password module: Choice, change');

clean_sessions();
done_testing();
