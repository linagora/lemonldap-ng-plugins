#!/usr/bin/perl

# JSON manager extensions are the only ones that a store may ship. The constants,
# the names, the texts and the regexps that they declare are written in Perl and
# JavaScript files by llng-build-manager-files: only the ones that can't become
# code in these files, nor break them, are accepted, by the store when it
# installs the plugin and by llng-build-manager-files when it reads the file.

use strict;
use warnings;
use Test::More;
use Data::Dumper;
use File::Temp qw(tempdir);
use FindBin;
use JSON;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";

BEGIN { push @INC, "$FindBin::Bin/stub" }

use StoreTest;
use Lemonldap::NG::Common::Store::Install;

my $script  = "$FindBin::Bin/../scripts/llng-build-manager-files";
my $install = "$FindBin::Bin/../lib/Lemonldap/NG/Common/Store/Install.pm";

sub node { return { insert_into => 'generalParameters', nodes => [@_] } }

sub attr {
    return { attributes => { myAttr => { type => 'text', @_ } } };
}

my %refused = (
    'code in a constant' =>
      { constants => { PE_MY => '300 + 0*system("touch /tmp/x")' } },
    'a string as constant'       => { constants => { PE_MY => 'abc' } },
    'an octal constant'          => { constants => { PE_MY => '0300' } },
    'a decimal constant'         => { constants => { PE_MY => 300.5 } },
    'a line break in a constant' => { constants => { PE_MY => "300\n" } },
    'a null constant'            => { constants => { PE_MY => undef } },
    'a non-scalar constant'      => { constants => { PE_MY => [300] } },
    'a boolean constant'         => { constants => { PE_MY => JSON::true } },
    'code in the name of a constant' =>
      { constants => { "PE_MY => 300, system('x'), PE_B" => 301 } },
    'a line break in the name of a constant' =>
      { constants => { "PE_MY\n" => 300 } },
    'a constant with the name of a Perl function' =>
      { constants => { time => 300 } },
    'constants in an array' => { constants => [ PE_MY => 300 ] },

    'a quote in an attribute name' =>
      { attributes => { "x'; system('x'); '" => { type => 'text' } } },
    'a quote in a leaf'     => { tree => node("x'; system('x'); '") },
    'a leaf with a space'   => { tree => node('a b') },
    'an empty leaf'         => { tree => node('') },
    'code in a title'       => { tree => node( { title => 'x=>`id`,y' } ) },
    'code in a nested leaf' => {
        tree => [
            node('good'),
            node(
                {
                    title => 'a',
                    nodes => [ { title => 'b', nodes => ['x)'] } ]
                }
            )
        ]
    },
    'code in a conditional leaf' =>
      { tree => node( { title => 'a', nodes_cond => ['x)'] } ) },
    'code in a group' =>
      { tree => node( { title => 'a', form => 'x', group => ['x)'] } ) },
    'code in the name of a ctree' =>
      { ctrees => { 'x = 1; system("x"); $y' => { nodes => ['good'] } } },
    'code in the leaf of a ctree' =>
      { ctrees => { oidcRPMetaDataNode => [ { nodes => ["x'y"] } ] } },

    'an array in a regexp'    => attr( test    => '^@{[system("x")]}$' ),
    'a reference in a regexp' => attr( test    => '^${\system("x")}$' ),
    'a variable in a regexp'  => attr( keyTest => '^$x[system("x")]' ),
    'an array after an escaped backslash' => attr( test => '\\\\@{[1]}' ),
    'a named array in a regexp'           => attr( test => '^@INC$' ),
    'code in a regexp' => attr( test => '^(?{system("x")})$' ),

    'BEGIN in a default value' =>
      attr( default => "x\n BEGIN', evil => 'y }\n" ),
    'BEGIN in a key of a default value' =>
      attr( default => { "x\nBEGIN" => 1 } ),
    'BEGIN in the label of an authentication module' =>
      { authPlugin => { k => 'My', v => "x\nBEGIN", roles => ['userDB'] } },
    'an array instead of an object' => [],

    # Manager::Build edits its output with regexps, even inside the strings
    'a "package" line in a default value' => attr(
        default => {
            "\x{100}\npackage " =>
              ";\n\" => 1, x => do { BEGIN { \$main::PWN = 1 } 1 }, #"
        }
    ),
    'a "use strict" line in a label' =>
      attr( select => [ { k => 'a', v => "x\nuse strict;\n" } ] ),
    'an empty line in a message'     => attr( msgFail    => "a\n\nb" ),
    'a carriage return in a message' => attr( keyMsgFail => "a\rb" ),
    'a Unicode line separator'       => attr( help       => "a\x{2028}b" ),
    'a C1 control character'         => attr( default    => "a\x{85}b" ),
    'a boolean lookalike in a key'   => attr(
        select => [ { k => 'a', 'x"true' => ': (globalThis.PWN = 1), //' } ]
    ),
    'a boolean lookalike in a value'        => attr( default => 'x"false' ),
    'a boolean lookalike in a nested value' =>
      attr( select => [ [ { k => 'a', v => 'x"true' } ] ] ),
    'a boolean lookalike in an authentication module' =>
      { authPlugin => [ { k => 'a"true', v => 'My', roles => ['userDB'] } ] },
    'the key placeholder' => attr( help => 'a"__KEY__,g=(PWN=7),h=//' ),
    'the key placeholder without quote'    => attr( get => ['__KEY__a'] ),
    'the key placeholder in a leaf'        => { tree => node('__KEY__a') },
    'a double quote in the help of a node' =>
      { tree => node( { title => 'a', help => 'x"true' } ) },
    'a filter that is not a name' =>
      { tree => node( { title => 'a', nodes_filter => 'x"true' } ) },
    'a form that is not a name' =>
      { ctrees => { x => { nodes => [ { title => 'a', form => 'x"' } ] } } },
    'a type that is not a name' =>
      { attributes => { myAttr => { type => 'x"true' } } },
    'a template that is not a text' => attr( template => "x\n" ),
    'a boolean'                     => attr( default  => JSON::true ),

    # Manager::Build removes the quotes of these ones
    '"true" as a key' => attr( select => [ { k => 'a', true => 1 } ] ),
    '"false" as a key of a default value' =>
      attr( default => { false => 'a' } ),
    '"true" as a nested key' => attr( default => { a => { true => 'a' } } ),
    'a number with leading zeros' =>
      attr( select => [ { k => 'a', v => '007' } ] ),
    'a number with leading zeros in a nested value' =>
      attr( default => { a => { b => '01' } } ),
    'a number with leading zeros in an authentication module' =>
      { authPlugin => { k => 'My', v => '01', roles => ['userDB'] } },
    'non-ASCII digits' =>
      attr( select => [ { k => 'a', v => "\x{661}\x{662}" } ] ),
    'an infinite number'           => attr( default => 9**9**9 ),
    'an infinite number as a type' =>
      { attributes => { myAttr => { type => 9**9**9 } } },
    'an infinite number in an unknown field' =>
      { tree => node( { title => 'a', other => -9**9**9 } ) },
    'an infinite number in a translation' =>
      { lang => { a => { en => 9**9**9 } } },

    'an escaped delimiter'     => attr( keyTest => '^a\\c\\' ),
    'a control escape'         => attr( test    => '^\\cA$' ),
    'a named character'        => attr( test    => '^\\N{U+41}$' ),
    'a quoting sequence'       => attr( test    => '\\Q$x\\E' ),
    'a user-defined property'  => attr( test    => '\\p{main::IsX}' ),
    'a trailing backslash'     => attr( test    => 'a\\' ),
    'an unescaped dollar'      => attr( test    => '[$]' ),
    'a line break in a regexp' => attr( test    => "a\nb" ),
    'a non-ASCII regexp'       => attr( test    => "^\x{100}\$" ),
    'postponed code'           => attr( test    => '(??{1})' ),
    'optimistic code'          => attr( test    => '(*{1})' ),
    'a comment in a regexp'    => attr( test    => '(?#x)' ),
    'a global regexp flag'     => attr( test    => 'a(?x)b' ),
    'an invalid regexp'        => attr( test    => '^(a$' ),
    'a regexp in an object'    => attr( test    => { keyTest => 'a' } ),
    'an attribute in an array' => { attributes => { myAttr => ['x'] } },
    'nodes in an object'       => { tree       => { nodes  => { a => 1 } } },
    'a node without title'     => { tree       => node( { nodes => ['a'] } ) },
    'a leaf that is an array'  => { tree       => node( ['a'] ) },
    'a tree that is a string'  => { tree       => 'x' },
);

my %accepted = (
    'constants' =>
      { constants => { PE_MY => 300, PE_MY_2 => '301', PE_NEG => -10 } },
    'names' => {
        attributes => {
            myAttr => { type => 'text', documentation => "It's \$a `doc`" }
        },
        tree => [
            node(
                {
                    title      => 'myTitle',
                    help       => 'plugin.html#my',
                    form       => 'simpleInputContainer',
                    nodes_cond => ['*myAttr'],
                }
            ),
            {}
        ],
        ctrees => {
            oidcRPMetaDataNode => {
                insert_into => 'oidcRPMetaDataOptions/oidcRPMetaDataOptionsX',
                nodes       => ['myAttr']
            }
        },
        lang => { myTitle => { en => "What's <new>" } },
    },
    'texts' => {
        attributes => {
            a => { type => 'int', default => 10, select => undef },
            b => {
                type    => 'text',
                default => "It's \$uid, d\x{e9}j\x{e0} \x{20ac}"
            },
            c => {
                type    => 'keyTextContainer',
                default => { '^/a?(b|c)' => 'true' }
            },
            d => { type => 'select', select => [ { k => 0, v => 'No' }, [] ] },
        },
        tree => node( { title => 'a', nodes => [ { title => 'b' } ] } ),
    },

    # Their quotes are not removed, or can be
    'numbers and booleans as texts' => {
        attributes => {
            a => { type => 'text', default => '0600' },
            b => {
                type    => 'keyTextContainer',
                default => { a => '01', b => "\x{661}", 10 => 'true' }
            },
            c => {
                type   => 'select',
                select => [
                    { k => '01', v => 'January' }, { k => 'false', v => '10' }
                ]
            },
        }
    },
    'unchecked fields' => {
        attributes => {
            a => {
                type          => 'text',
                documentation => "JSON: `{\"a\": \"true\"}`\nand \\",
                comment       => [ "\npackage x;\n", JSON::true ],
            }
        },
        lang => { a       => { en => "Say \"true\"\n" } },
        meta => { license => "x\n\"true" },
    },
    'regexps' => {
        attributes => {
            a => { type => 'text', test    => '^(?:8|9|1[0-9]|20)$' },
            b => { type => 'text', keyTest => '^[\\x21\\x23-\\x5B]+$' },
            c => { type => 'text', test    => '^(?:a$|[^@\\s]+\\@[^@]+\\$)$' },
            d => { type => 'text', test => '^https?://[^/@]+(?i:/x)?/(?!a)' },
            e => { type => 'text', test => '' },
        },
        authPlugin =>
          [ { k => 'My', v => 'My module', roles => ['authentication'] } ],
    },
);

# 1. The function, and its copy
my $check = Lemonldap::NG::Common::Store::Install->can('json_extension_error')
  or BAIL_OUT('no check in Store::Install');

sub source {
    my ($file) = @_;
    open my $fh, '<', $file or die "$file: $!";
    my ($code) = do { local $/; <$fh> }
      =~ /^(sub json_extension_error \{.*?^\})/ms;
    return $code;
}
is( source($script), source($install), 'the two copies are identical' );

# The extensions are checked once decoded
my $json = JSON->new->utf8->allow_nonref;
for my $what ( sort keys %refused ) {
    my $source = $json->encode( $refused{$what} );

    # An infinite number is written 1e999 in JSON
    $source =~ s/"?inf\w*"?/1e999/gi if $what =~ /infinite/;
    ok( $check->( $json->decode($source) ), "$what is refused" );
}
$json->canonical;
for my $what ( sort keys %accepted ) {
    my $source = $json->encode( $accepted{$what} );
    my $data   = $json->decode($source);
    is( $check->($data),      undef,   "$what: accepted" );
    is( $json->encode($data), $source, '... and left unchanged' );
}

# The error tells where the problem is
for (
    [ 'a double quote in the help of a node', 'tree: node a: help: ' ],
    [ 'a line break in a regexp',             'attribute myAttr: test: ' ],
    [ 'a "use strict" line in a label',       'attribute myAttr: select: ' ],
    [ 'code in the leaf of a ctree', q(ctree oidcRPMetaDataNode: .*'x'y') ],
    [ 'a string as constant',        'constant PE_MY: ' ],
  )
{
    my ( $what, $re ) = @$_;
    like( $check->( $refused{$what} ), qr/^$re/, "error for $what" );
}

# What is accepted must still be data once written like Manager::Build does. The
# substitutions are the ones of its mydump() and run()
sub still_data {
    my ( $value, $re ) = @_;
    no warnings;
    my $data = { default => $value };
    if ( defined $re ) {
        $data->{test} = eval { qr/$re/ } or return 0;
    }
    local $Data::Dumper::Deparse  = 1;
    local $Data::Dumper::Deepcopy = 1;
    local $Data::Dumper::Sortkeys = 1;
    my $perl = Dumper($data);
    $perl =~ s/^\s*(?:use strict;|package .*?;|)\n//gm;
    $perl =~ s/\n\s*BEGIN.*?\}\n/\n/sg;
    local $main::PWN;
    our $VAR1 = undef;
    { no strict; eval "$perl; 1" or return 0; }
    return 0 if $main::PWN;
    return 0 if $json->encode( $VAR1->{default} ) ne $json->encode($value);

    # Data::Dumper escapes the slashes
    my ( $got, $expected ) = map { s{\\(.)}{$1 eq '/' ? '/' : "\\$1"}gesr }
      map { $_ // '' } $VAR1->{test}, $data->{test};
    return 0 if $got ne $expected;

    my $js = $json->encode($value);
    $js =~ s!"__KEY__!tpl+"s/"+key+"/"+"!mg;
    $js =~ s/"(true|false)"/$1/sg;
    $js =~ s/:\s*"(\d+)"\s*(["\}])/:$1$2/sg;
    my $back = eval { $json->decode($js) } or return 0;
    return $json->encode($back) eq $json->encode($value);
}
ok( still_data( { a => 'b' }, '^a/b$' ), 'data are still data once written' );
ok( !still_data(@$_),                    '... and the test sees an injection' )
  for (
    [
        $refused{'a "package" line in a default value'}{attributes}{myAttr}
          {default}
    ],
    [ {}, 'a\\c\\' ],
    [ { 'x"true' => ': 1' } ],
    [ ['a"__KEY__'] ],
  );

# Pieces of the known injections in random order. The seed is fixed. "x" avoids
# the texts that are only a boolean or a number, converted on purpose
srand(42);
no warnings 'qw';
my @pieces = (
    qw~' " \\ / $ @ { } [ ] ( \) | ? ^ . * + # % 1 é true false __KEY__ \\c \\Q~,
    qw~\\N \\/ \\$ \\@ \\\\ \\x41 [^ (?: (?! (?i: (?{ (?? (*{ $main::PWN=1 =pod~,
    '@{[$main::PWN=1]}',
    "',\$main::PWN=1,'",
    '/;$main::PWN=1;qr/',
    "\n",
    "\r",
    "\npackage ",
    ";\n",
    "\nuse strict;\n",
    "\nBEGIN",
    "}\n",
    "\n\n",
    ' ',
    "\x{100}",
    "\x{e9}",
    '"true',
    ':"1"',
    ',PWN=1,',
    '//',
    '"__KEY__',
    ':',
    ',',
);
my $random = sub {
    join '', map { $pieces[ rand @pieces ] } 1 .. 1 + int rand shift;
};
my ( $texts, $regexps, @escaped ) = ( 0, 0 );
for ( 1 .. 20000 ) {
    my ( $key, $text, $re ) =
      ( 'x' . $random->(2), 'x' . $random->(4), $random->(5) );
    if ( !$check->( attr( default => { $key => $text } ) ) ) {
        $texts++;
        push @escaped, "$key => $text" unless still_data( { $key => $text } );
    }
    if ( !$check->( attr( test => $re ) ) ) {
        $regexps++;
        push @escaped, $re unless still_data( {}, $re );
    }
}
is_deeply( \@escaped, [], 'no code in what is accepted at random' );
cmp_ok( $texts,   '>', 1000, "... with enough texts ($texts)" );
cmp_ok( $regexps, '>', 1000, "... with enough regexps ($regexps)" );

# The extensions of this repository
for my $file (
    glob("$FindBin::Bin/../../plugins/*/manager-overrides/*.json"),
    glob(
"$FindBin::Bin/../../open-bastion/llng/plugins/*/manager-overrides/*.json"
    )
  )
{
    open my $fh, '<', $file or die $!;
    my $data = $json->decode( do { local $/; <$fh> } );
    ( my $name = $file ) =~ s{.*/}{};
    is( $check->($data), undef, "$name is accepted" );
}

# The JSON files must still be readable once written like Manager::Build does:
# this is what scanTree() gives for an attribute, and the substitutions of run()
sub readable {
    my ($attr) = @_;
    my $leaf = {
        id    => 'myAttr',
        title => 'myAttr',
        type  => $attr->{type},
        map { defined $attr->{$_} ? ( $_ => $attr->{$_} ) : () }
          qw(default help select get template)
    };
    my $default = $attr->{default};
    if ( ref $default eq 'HASH' ) {
        $leaf->{default} = [];
        push @{ $leaf->{default} },
          {
            id    => "myAttr/$_",
            title => $_,
            type  => 'keyText',
            data  => $default->{$_}
          }
          for sort keys %$default;
    }
    my $enc     = JSON->new->allow_nonref->canonical;
    my @sources = map { $enc->pretty($_)->encode( [$leaf] ) } 0, 1;
    for my $js (@sources) {
        $js =~ s/"(true|false)"/$1/sg;
        $js =~ s/:\s*"(\d+)"\s*(["\}])/:$1$2/sg;
        eval { $enc->decode($js); 1 } or return 0;
    }
    return 1;
}
my @scalars = (
    qw(true false 0 10 01 007 a k v 1e5 -1),
    "\x{661}", "1\x{662}", '', 0, 12
);
my $random_value;
$random_value = sub {
    my ($depth) = @_;
    my $kind = $depth ? int rand 4 : 0;
    return $scalars[ rand @scalars ] if $kind < 2;
    my @content = map { $random_value->( $depth - 1 ) } 1 .. 1 + int rand 2;
    return $kind == 2
      ? \@content
      : { map { ( $scalars[ rand @scalars ] => $_ ) } @content };
};
my ( $kept, $broken, @unreadable ) = ( 0, 0 );
for ( 1 .. 10000 ) {
    my $attr = {
        type => 'text',
        $_ % 2
        ? ( default => { a => $random_value->(3), k => $random_value->(1) } )
        : ( select => [ $random_value->(3) ] )
    };
    my $readable = readable($attr);
    $broken++ unless $readable;
    next if $check->( { attributes => { myAttr => $attr } } );
    $kept++;
    push @unreadable, $json->encode($attr) unless $readable;
}
is_deeply( \@unreadable, [], 'no broken JSON in what is accepted at random' );
cmp_ok( $kept,   '>', 1000, "... with enough values ($kept)" );
cmp_ok( $broken, '>', 1000, "... and enough broken ones ($broken)" );

# 2. llng-build-manager-files
sub build {
    my ($content) = @_;
    my $dir = tempdir( CLEANUP => 1 );
    write_file( "$dir/overrides/ext.json", $json->encode($content) );
    local $ENV{PERL5LIB} = join ':', "$FindBin::Bin/../lib",
      grep( { defined and length } $ENV{PERL5LIB} ), "$FindBin::Bin/stub";
    my @out = map { "--$_-file=/dev/null" }
      qw(struct new-struct conftree manager-constants manager-attributes
      default-values conf-constants reverse-tree handler-status-constants
      new-manager-attributes new-manager-definitions new-manager-tree);
    my $pid = open my $fh, '-|';
    die "fork: $!" unless defined $pid;

    unless ($pid) {
        open STDERR, '>&', \*STDOUT;
        exec $^X, $script, "--plugins-dir=$dir/overrides", @out,
          "--portal-constants-file=$dir/Constants.pm",
          "--lang-dir=$dir/lang";
    }
    my $output = do { local $/; <$fh> };
    close $fh;
    my $code = $? >> 8;
    my $constants;
    if ( open my $res, '<', "$dir/Constants.pm" ) {
        local $/;
        $constants = <$res>;
    }
    return ( $code, $output, $constants );
}

my ( $code, $out, $constants ) =
  build( { constants => { PE_MY => 300, PE_MY_2 => 301 } } );
is( $code, 0, 'llng-build-manager-files accepts integers' ) or diag $out;
like( $constants, qr/PE_MY\s+=> 300,/, '... and writes them' );
for my $what (
    'code in a constant',
    'a constant with the name of a Perl function',
    'code in a title',
    'an array in a regexp',
    'BEGIN in a default value',
    'a "package" line in a default value',
    'an escaped delimiter',
    'a boolean lookalike in a key',
    'the key placeholder',
    'a number with leading zeros',
    '"true" as a key'
  )
{
    ( $code, $out, $constants ) = build( $refused{$what} );
    isnt( $code, 0, "llng-build-manager-files refuses $what" );
    like( $out, qr{^Error \[.*/ext\.json\]: }m, '... and names the file' );
    is( $constants, undef, '... before writing anything' );
}

# 3. The store
SKIP: {
    skip 'gpg not installed', 1 unless have_gpg();
    my $env = new_env();
    my $key = gen_key( $env, 'store' );

    # Files are given by name, to also check the subdirectories
    my %plugins = (
        good => { 'my.json' => $json->encode( $accepted{names} ) },
        code =>
          { 'my.json' => $json->encode( $refused{'code in a constant'} ) },
        sub =>
          { 'sub/my.json' => $json->encode( $refused{'a quote in a leaf'} ) },
        syntax => { 'my.json' => '{ "constants": ' },
        text   => {
            'my.json' =>
              $json->encode( $refused{'a boolean lookalike in a key'} )
        },
    );
    my $url = make_store(
        $env, 'store',
        key     => $key,
        plugins => [
            map {
                my $files = $plugins{$_};
                {
                    name    => $_,
                    version => '1.0',
                    signer  => $key,
                    files   => {
                        map { ( "manager-overrides/$_" => $files->{$_} ) }
                          keys %$files
                    }
                }
            } sort keys %plugins
        ]
    );
    ( $code, $out ) = run_store( $env, {}, 'add-store', $url );
    is( $code, 0, "add-store $url" ) or diag $out;

    ( $code, $out ) = run_store( $env, {}, 'install', 'good' );
    is( $code, 0, 'a plugin with an accepted extension is installed' )
      or diag $out;
    ok( -e "$env->{dir}/overrides/my.json", '... with its extension' );
    unlink "$env->{dir}/overrides/my.json";

    for my $name (qw(code sub syntax text)) {
        ( $code, $out ) = run_store( $env, {}, 'install', $name );
        isnt( $code, 0, "plugin '$name' is refused" );
        like(
            $out,
            qr{Manager extension manager-overrides/\S+ rejected: \S},
            '... because of its manager extension'
        );
        ok( !-e "$env->{autoload}/$name.json", '... and nothing is installed' );
    }
}

done_testing();
