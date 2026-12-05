#!/usr/bin/perl

# The install step enforces what a store may ship and what it may install,
# even for a store whose archives are validly signed:
#   - GHSA-wqq5: the archive layout is restricted (Perl only as
#     Lemonldap/NG/*.pm under lib/, JSON only under manager-overrides/ and
#     autoload/); a .pm in manager-overrides/ (eval'd as root by the manager
#     rebuild) or code outside the namespace is refused;
#   - GHSA-xgmj: the archive's plugin.json must name the requested plugin and
#     the version the index advertised, and a rollback to an older installed
#     version is refused without --force.

use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";

BEGIN { push @INC, "$FindBin::Bin/stub" }

use StoreTest;

plan skip_all => 'gpg not installed' unless have_gpg();

my $env = new_env();
my $key = gen_key( $env, 'store' );

my $url = make_store(
    $env, 'store',
    key     => $key,
    plugins => [
        { name => 'good', version => '1.0', signer => $key },

        # GHSA-wqq5: validly signed, but ships code it must not ship
        {
            name    => 'evilmo',
            version => '1.0',
            signer  => $key,
            files   => {
                'manager-overrides/evil.pm' => "system('touch /tmp/pwn');\n",
            },
        },
        {
            name    => 'evillib',
            version => '1.0',
            signer  => $key,
            files   => { 'lib/Evil/Module.pm' => "package Evil::Module;\n1;\n" },
        },
        {
            name    => 'evilext',
            version => '1.0',
            signer  => $key,
            files => { 'lib/Lemonldap/NG/Sneaky.pmc' => "1;\n" },
        },

        # Code under a served data sink (not in @INC, not eval'd) is still
        # refused as defence in depth.
        {
            name    => 'evilstatic',
            version => '1.0',
            signer  => $key,
            files   => { 'portal-static/pwn.pm' => "1;\n" },
        },

        # The publish workflow tars the whole plugin tree (minus */t), so an
        # archive legitimately carries directories that are never installed.
        # They must be ignored, not rejected.
        {
            name    => 'sidecar',
            version => '1.0',
            signer  => $key,
            files   => {
                'examples/demo.pl' => "#!/usr/bin/perl\n1;\n",
                'scripts/setup.sh' => "#!/bin/sh\necho hi\n",
                'debian/control'   => "Source: sidecar\n",
            },
        },

        # GHSA-xgmj: the archive's plugin.json disagrees with the index entry
        {
            name    => 'misname',
            version => '1.0',
            signer  => $key,
            meta    => { name => 'somethingelse', version => '1.0' },
        },
        {
            name    => 'misver',
            version => '2.0',
            signer  => $key,
            meta    => { name => 'misver', version => '1.0' },
        },

        # GHSA-xgmj: two versions of one plugin, to exercise rollback refusal
        { name => 'dg', version => '1.0', signer => $key },
        { name => 'dg', version => '2.0', signer => $key },
    ]
);

my ( $c, $o ) = run_store( $env, {}, 'add-store', $url );
is( $c, 0, "add-store $url" ) or diag $o;

# Sanity: a well-formed plugin installs
( $c, $o ) = run_store( $env, {}, 'install', 'good' );
is( $c, 0, 'a well-formed plugin installs' ) or diag $o;

# --- GHSA-wqq5 ------------------------------------------------------------
for my $t (
    [ 'evilmo',     qr/layout rejected/i, 'a .pm under manager-overrides/' ],
    [ 'evillib',    qr/layout rejected/i, 'Perl outside Lemonldap::NG::' ],
    [ 'evilext',    qr/layout rejected/i, 'a non-.pm sink under lib/' ],
    [ 'evilstatic', qr/layout rejected/i, 'code under portal-static/' ],
  )
{
    my ( $name, $re, $what ) = @$t;
    my ( $code, $out ) = run_store( $env, {}, 'install', $name );
    isnt( $code, 0, "install refused: $what" ) or diag $out;
    like( $out, $re, "... reported as a layout rejection ($what)" );
    ok( !-e "$env->{autoload}/$name.json", "... nothing installed ($what)" );
}

# A plugin that also ships non-install directories (examples/, scripts/,
# debian/) installs: those are ignored, not rejected.
( $c, $o ) = run_store( $env, {}, 'install', 'sidecar' );
is( $c, 0, 'a plugin shipping examples/, scripts/, debian/ installs' )
  or diag $o;
ok( -e "$env->{autoload}/sidecar.json",
    '... its autoload JSON is still installed' );

# --- GHSA-xgmj: archive/index binding -------------------------------------
( $c, $o ) = run_store( $env, {}, 'install', 'misname' );
isnt( $c, 0, 'install refused when plugin.json names another plugin' );
like( $o, qr/declares plugin 'somethingelse'|refusing to install/, '... reason' );

( $c, $o ) = run_store( $env, {}, 'install', 'misver' );
isnt( $c, 0, 'install refused when plugin.json version != index version' );
like( $o, qr/version '1\.0'.*advertised '2\.0'|refusing to install/,
    '... reason' );

# --- GHSA-xgmj: rollback refusal ------------------------------------------
( $c, $o ) = run_store( $env, {}, 'install', 'dg', '--version=2.0' );
is( $c, 0, 'install dg 2.0' ) or diag $o;
is( read_state($env)->{installed}{dg}{version}, '2.0', '... recorded as 2.0' );

( $c, $o ) = run_store( $env, {}, 'install', 'dg', '--version=1.0' );
isnt( $c, 0, 'rollback to dg 1.0 refused' );
like( $o, qr/rollback|newer installed version/, '... reason' );
is( read_state($env)->{installed}{dg}{version},
    '2.0', '... still 2.0 after refusal' );

( $c, $o ) = run_store( $env, {}, 'install', 'dg', '--version=1.0', '--force' );
is( $c, 0, '--force allows the rollback' ) or diag $o;
is( read_state($env)->{installed}{dg}{version},
    '1.0', '... now 1.0 with --force' );

done_testing();
