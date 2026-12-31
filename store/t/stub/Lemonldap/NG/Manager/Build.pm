package Lemonldap::NG::Manager::Build;

# Used only when LemonLDAP::NG is not installed: only writes the constants, as
# they are, like the real one

sub run {
    my ( $class, %args ) = @_;
    my $constants =
      Lemonldap::NG::Manager::Build::PortalConstants::portalConstants();
    open my $fh, '>', $args{portalConstantsFile} or die $!;
    print $fh "use constant {\n",
      ( map { "    $_ => $constants->{$_},\n" } sort keys %$constants ),
      "};\n1;\n";
    close $fh;
}

1;
