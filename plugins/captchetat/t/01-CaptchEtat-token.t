use strict;
use warnings;
use Test::More;
use File::Temp;
use Lemonldap::NG::Common::Logger::Std;

# The token comes from an anonymous client: whatever it holds, a request must
# not be able to write a line of its choice in the logs.

BEGIN {
    # The module of the plugin, not the one that LLNG ships since 2.23
    require FindBin;
    require "$FindBin::RealBin/../lib/Lemonldap/NG/Portal/Captcha/CaptchEtat.pm";
}

my $logger = Lemonldap::NG::Common::Logger::Std->new( { logLevel => 'debug' } );

# Logs the token like Lib::OneTimeToken
{

    package t::Ott;
    our @CALLS;
    sub new { return bless {}, shift }

    sub getToken {
        my ( $self, $id ) = @_;
        push @CALLS, $id;
        $logger->notice("Bad (or expired) token $id");
        return $id =~ /^good/ ? { captchaId => 'uuid' } : undef;
    }

    package t::Portal;
    sub new              { return bless {}, shift }
    sub sendError        { return [ $_[3], [], [ $_[2] ] ] }
    sub sendJSONresponse { return [ 200, [], [ $_[2] ] ] }

    package t::Request;
    sub new { my ( $class, %args ) = @_; return bless {%args}, $class }
    sub param { return $_[0]->{ $_[1] } }

    package t::CaptchEtat;
    our @ISA = ('Lemonldap::NG::Portal::Captcha::CaptchEtat');
    sub logger        { return $logger }
    sub ott           { return t::Ott->new }
    sub p             { return t::Portal->new }
    sub _getOAuthToken { return }
    sub _fetchAudio   { return 'audio' }
}

my $captcha = bless {}, 't::CaptchEtat';

# Returns the result of a method and the lines that it logged
sub run {
    my ( $method, %params ) = @_;
    @t::Ott::CALLS = ();
    my $log = File::Temp->new;
    open my $stderr, '>&', \*STDERR or die $!;
    open STDERR, '>', $log->filename or die $!;
    my $res = eval { $captcha->$method( t::Request->new(%params) ) };
    my $err = $@;
    open STDERR, '>&', $stderr or die $!;
    die $err if $err;
    open my $fh, '<', $log->filename or die $!;
    return ( $res, <$fh> );
}

my $fake = '[Thu Dec 31 00:00:00 2026] [LLNG:1] [notice] Good login for admin';
for my $token (
    "x\n$fake", "x\r$fake", "\n$fake", "x\n", "x\e[2K$fake", "x y",
    "x\x{2028}y", 'a' x 5000
  )
{
    ( my $name = substr( $token, 0, 12 ) ) =~ s/([^ -~])/sprintf '\\x%x', ord $1/ge;

    my ( $res, @log ) =
      run( 'check_captcha', token => $token, captcha => 'abc' );
    ok( !$res, "check_captcha refuses the token $name" );
    is( scalar @log, 1, '... with a single line in the logs' );
    unlike( join( '', @log ), qr/Good login|aaaa|x y/,
        '... that does not hold the token' );
    is_deeply( \@t::Ott::CALLS, [], '... which is not searched' );

    ( $res, @log ) = run( '_sendAudio', token => $token );
    is( $res->[0], 400, 'the audio captcha refuses it' );
    is( scalar @log, 1, '... with a single line in the logs' );
    is_deeply( \@t::Ott::CALLS, [], '... and it is not searched' );
}

# Ids of OneTimeToken: with a local cache, then in the global storage
my $hex = '0123456789abcdef' x 4;
for my $token ( "1798675200_$hex", $hex, '1798675200_4242' ) {
    my ( $res, @log ) =
      run( 'check_captcha', token => $token, captcha => 'abc' );
    ok( !$res, 'an unknown token is refused' );
    is_deeply( \@t::Ott::CALLS, [$token], '... after having been searched' );
    ok( ( grep { /CaptchEtat: token $token is invalid/ } @log ),
        '... and is logged' );
}
my ($res) = run( '_sendAudio', token => "good_$hex" );
is( $res->[0], 200, 'the audio captcha accepts a valid token' );

done_testing();
