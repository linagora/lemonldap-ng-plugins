use warnings;
use Test::More;
use strict;
use HTTP::Response;
use JSON;

# The answer of the remote OP must stay on one short line in the logs
{

    package t::Oidc;
    our ( $response, @lines );
    sub new { return bless {}, shift }

    sub opOptions {
        return { op => { oidcOPMetaDataOptionsUsePAR => 'required' } };
    }

    sub opMetadata {
        return {
            op => { conf => { pushed_authorization_request_endpoint => 'x' } }
        };
    }
    sub ua   { return $_[0] }
    sub post { return $response }

    # Logger
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { push @lines, $_[1]; return 1 };
    }
}

require Lemonldap::NG::Portal::Main;
require Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequestClient;
{

    package t::Client;
    our @ISA = ('Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequestClient');
    sub oidc   { return t::Oidc->new }
    sub logger { return t::Oidc->new }
}

my $evil  = "x\nforged\r\e[31m" . 'A' x 1000;
my %cases = (
    'status line' => [ 'PAR request failed',  400, $evil, '' ],
    'error body'  => [ 'PAR error response',  400, 'Bad', $evil ],
    'bad JSON'    => [ 'Failed to parse PAR', 201, 'OK',  "[\nforged" ],
    'request_uri' =>
      [ 'PAR successful', 201, 'OK', encode_json( { request_uri => $evil } ) ],
);
for my $case ( sort keys %cases ) {
    my ( $prefix, $code, $message, $body ) = @{ $cases{$case} };
    @t::Oidc::lines    = ();
    $t::Oidc::response = HTTP::Response->new( $code, $message, [], $body );
    my $client = bless {}, 't::Client';
    $client->usePAR( undef, 'op', {} );
    my @found = grep { /^\Q$prefix\E.*forged/s } @t::Oidc::lines;
    ok( scalar @found, "$case is logged" );
    ok( !( grep { /[^\x20-\x7E]/ or length > 400 } @found ),
        "$case: on a single short line" )
      or diag explain \@found;
}

done_testing();
