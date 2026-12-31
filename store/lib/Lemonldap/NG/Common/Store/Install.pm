package Lemonldap::NG::Common::Store::Install;

use strict;
use warnings;
use Archive::Tar;
use File::Basename qw(dirname basename);
use File::Copy     qw(copy);
use File::Path     qw(make_path remove_tree);
use File::Find;
use File::Temp qw(tempdir);
use JSON;

our $VERSION = '2.23.0';

# Default paths - placeholders replaced during installation
my $DEFAULT_PORTALTEMPLATESDIR = '/usr/share/lemonldap-ng/portal/templates';
my $DEFAULT_PORTALSTATICDIR    = '/usr/share/lemonldap-ng/portal/htdocs/static';
my $DEFAULT_MANAGERSTATICDIR   = '/usr/share/lemonldap-ng/manager/htdocs/static';
my $DEFAULT_MANAGERTEMPLATESDIR =
  '/usr/share/lemonldap-ng/manager/htdocs/templates';
my $DEFAULT_CONFDIR            = '/etc/lemonldap-ng';

# Derive INSTALLSITELIB from where this module was loaded
my $DEFAULT_INSTALLSITELIB;
if ( my $path = $INC{'Lemonldap/NG/Common/Store/Install.pm'} ) {
    ( $DEFAULT_INSTALLSITELIB = $path ) =~
      s|/Lemonldap/NG/Common/Store/Install\.pm$||;
}

# Mapping of archive directories to system destinations
my %DIR_MAP = (
    'lib'               => \$DEFAULT_INSTALLSITELIB,
    'manager-overrides' => undef,    # handled via managerOverridesDir config
    'autoload'          => undef,    # handled via autoloadDir config
    'portal-templates'  => \$DEFAULT_PORTALTEMPLATESDIR,
    'portal-static'     => \$DEFAULT_PORTALSTATICDIR,
    'manager-static'    => \$DEFAULT_MANAGERSTATICDIR,
    'manager-templates' => \$DEFAULT_MANAGERTEMPLATESDIR,
);

sub new {
    my ( $class, %args ) = @_;

    # If placeholder was not substituted at install time, fall back to the
    # upstream packaging default so in-tree runs / tests keep working.
    my $confdir =
      ( $DEFAULT_CONFDIR =~ /^__.*__$/ )
      ? '/etc/lemonldap-ng'
      : $DEFAULT_CONFDIR;

    my $self = bless {
        managerOverridesDir => $args{managerOverridesDir}
          || "$confdir/manager-overrides.d",
        autoloadDir    => $args{autoloadDir} || "$confdir/autoload.d",
        allowOverwrite => $args{allowOverwrite} || 0,
    }, $class;
    return $self;
}

# Extract and validate a plugin archive
# Returns (success, plugin_info_or_error, extracted_dir)
sub extractAndValidate {
    my ( $self, $archive_path ) = @_;

    # Extract to temp directory
    my $tmpdir = tempdir( CLEANUP => 1 );
    my $tar    = Archive::Tar->new();

    unless ( $tar->read($archive_path) ) {
        return ( 0, "Failed to read archive: " . $tar->error(), undef );
    }

    # Security: validate all paths before extraction
    for my $entry ( $tar->get_files() ) {
        my $file = $entry->name;
        if ( $file =~ /\.\./ ) {
            return ( 0, "Archive contains path traversal: $file", undef );
        }
        if ( $entry->is_symlink || $entry->is_hardlink ) {
            return ( 0, "Archive contains symlink or hardlink: $file", undef );
        }
    }

    $tar->setcwd($tmpdir);
    unless ( $tar->extract() ) {
        return ( 0, "Failed to extract archive: " . $tar->error(), undef );
    }

    # Find the plugin root directory (first level dir in archive)
    opendir my $dh, $tmpdir or return ( 0, "Cannot read temp dir: $!", undef );
    my @entries = grep { $_ !~ /^\./ && -d "$tmpdir/$_" } readdir $dh;
    closedir $dh;

    unless ( @entries == 1 ) {
        return ( 0, "Archive must contain exactly one top-level directory",
            undef );
    }

    my $plugin_dir = "$tmpdir/$entries[0]";

    # Read and validate plugin.json
    my $meta_file = "$plugin_dir/plugin.json";
    unless ( -r $meta_file ) {
        return ( 0, "Archive missing plugin.json", undef );
    }

    open my $fh, '<', $meta_file
      or return ( 0, "Cannot read plugin.json: $!", undef );
    local $/;
    my $content = <$fh>;
    close $fh;

    my $meta;
    eval { $meta = JSON->new->utf8->decode($content) };
    if ($@) {
        return ( 0, "Invalid plugin.json: $@", undef );
    }

    # Validate required fields
    for my $field (qw(name version)) {
        unless ( $meta->{$field} ) {
            return ( 0, "plugin.json missing required field: $field", undef );
        }
    }

    # Validate the files that will actually be installed. A store archive that
    # passed GPG/SHA verification is still only as trusted as the store it came
    # from; enforce the documented install layout so that even a malicious or
    # compromised store cannot (GHSA-wqq5):
    #   - drop Perl code outside the Lemonldap::NG:: namespace or under a
    #     non-".pm" extension (.pmc/.so/...) into @INC via lib/;
    #   - ship a ".pm" in manager-overrides/, which rebuildManager would then
    #     eval as root;
    #   - smuggle a non-regular file into an install sink.
    # Only the directories installFiles() actually copies are install sinks.
    # The publish workflow ships the whole plugin tree (minus */t), so an
    # archive can also carry directories that are never installed (examples/,
    # scripts/, debian/, ...) and root files (README, CHANGELOG, ...); those
    # are ignored here rather than rejected, since installFiles() never copies
    # them. Data sinks that are only served (templates, static) are not in
    # @INC and not eval'd, but still refuse Perl/CGI code as defence in depth.
    my %DIR_RULES = (
        lib                 => qr{\ALemonldap/NG/[\w-]+(?:/[\w-]+)*\.pm\z},
        'manager-overrides' => qr{\A[\w-]+(?:/[\w-]+)*\.json\z},
        autoload            => qr{\A[\w-]+(?:/[\w-]+)*\.json\z},
        'portal-translations' => qr{\A[\w-]+(?:/[\w-]+)*\.json\z},
    );

    # Top-level directories that installFiles() copies: the %DIR_MAP sinks plus
    # portal-translations (merged separately). A file outside them is ignored.
    my %INSTALL_TOP =
      ( ( map { $_ => 1 } keys %DIR_MAP ), 'portal-translations' => 1 );

    # Executable code refused in the data sinks that have no positive rule.
    my $CODE_EXT = qr{\.(?:pm|pmc|pl|pod|cgi|so|phtml|psgi)\z}i;

    my @offending;
    File::Find::find( {
            wanted => sub {
                my $path = $File::Find::name;
                ( my $rel = $path ) =~ s|^\Q$plugin_dir\E/?||;
                return unless length $rel;    # the plugin root itself

                # Not under an install sink (other top-level directory or a
                # root file): never copied, so not our concern.
                return unless $rel =~ m{/};
                my ($top) = split m{/}, $rel, 2;
                return unless $INSTALL_TOP{$top};

                # Within an install sink, every member must be a plain regular
                # file: no symlink, device, fifo, etc.
                if ( -l $path ) {
                    push @offending, "$rel (symlink)";
                    return;
                }
                stat $path;
                return if -d _;
                unless ( -f _ ) {
                    push @offending, "$rel (not a regular file)";
                    return;
                }

                ( my $within = $rel ) =~ s|\A\Q$top\E/||;
                if ( my $rule = $DIR_RULES{$top} ) {
                    push @offending, $rel unless $within =~ $rule;
                }
                elsif ( $within =~ $CODE_EXT ) {
                    push @offending, "$rel (executable code in a data sink)";
                }
            },
            no_chdir => 1,
        },
        $plugin_dir
    );
    if (@offending) {
        return (
            0,
            "Archive layout rejected: files outside the allowed install "
              . "layout (Perl only as Lemonldap/NG/*.pm under lib/, JSON only "
              . "under manager-overrides/, autoload/, portal-translations/, no "
              . "code under the served template/static sinks): "
              . join( ', ', @offending ),
            undef
        );
    }

    # The content of a JSON manager extension must not become code in the files
    # generated from it. llng-build-manager-files does the same check, but not
    # the one of LLNG.
    my @extensions;
    File::Find::find( {
            wanted   => sub { push @extensions, $_ if /\.json\z/ and -f $_ },
            no_chdir => 1,
        },
        "$plugin_dir/manager-overrides"
    ) if -d "$plugin_dir/manager-overrides";
    for my $file ( sort @extensions ) {
        my $data = eval {
            open my $ext, '<', $file or die "$!\n";
            JSON->new->utf8->decode( do { local $/; <$ext> } );
        };
        my $error = $@ || json_extension_error($data) or next;
        ( my $rel = $file ) =~ s|\A\Q$plugin_dir\E/||;
        return ( 0, "Manager extension $rel rejected: $error", undef );
    }

    return ( 1, $meta, $plugin_dir );
}

# Refuse the JSON extensions whose content would become code in the files
# generated from them, or would break these files. This does not make an
# extension harmless: it can still set default values of the configuration,
# including those that name modules or hold expressions.
#
# Manager::Build writes the names as they are in Perl and JavaScript, the
# regexps between slashes, and edits its output with regexps which ignore the
# limits of the strings. So this is a list of what is accepted, not of what is
# dangerous. The fields that are not written in code (documentation, lang,
# unknown ones) are not checked.
#
# The same function is in llng-build-manager-files and in Store::Install: each
# one can be used without the other. Keep them identical (see
# store/t/05-store-overrides.t).
#
# Returns an error, or undef if the extension is acceptable
sub json_extension_error {
    my ($data) = @_;

    # __KEY__ is replaced by an expression in conftree.js
    my $name = qr/\A(?!.*__KEY__)[A-Za-z_][A-Za-z0-9_]*\z/;
    my $text = qr/\A(?!.*__KEY__)[^\p{Cc}\p{Zl}\p{Zp}"\\]*\z/;

    # No variable, no embedded code, and no escape sequence that Perl could read
    # differently between slashes ("\c\", "\Q", "\N{}"...)
    my $regexp = qr{\A(?:
        [\x20-\x23\x25-\x27\x29-\x3f\x41-\x5b\x5d-\x7e]  # ASCII except $ ( @ \
      | \$ (?= [|)] | \z )                               # only as an anchor
      | \@ (?= [][\\] )                                 # can't be an array
      | \( (?! [?*] )
      | \(\? (?: [:=!] | <[=!] | i: )
      | \\ (?: [!-/:-\@\[-`\{-~] | [dDsSwWhHvVRbBAzZtnrf]
             | x[0-9A-Fa-f]{2} | x\{[0-9A-Fa-f]{1,6}\} )
    )*+\z}x;

    return 'not a JSON object' unless ref $data eq 'HASH';
    for my $key (qw(attributes ctrees constants)) {
        return "$key is not an object"
          if $data->{$key} and ref $data->{$key} ne 'HASH';
    }

    # The files that hold the unknown fields are JSON too
    my $json = JSON->new->canonical->allow_nonref;
    for my $part ( sort keys %$data ) {
        my $list = $data->{$part};
        for my $key ( ref $list eq 'HASH' ? sort keys %$list : '' ) {
            my $value = $key eq '' ? $list : $list->{$key};
            return "$part $key: infinite number or invalid text"
              unless eval { $json->decode( $json->encode($value) ); 1 };
        }
    }
    my @texts;    # [ description, value ]

    my $constants = $data->{constants} || {};
    for my $key ( sort keys %$constants ) {
        return "invalid constant name '$key'"
          unless $key =~ /\APE_[A-Za-z0-9_]+\z/;
        my $value = $constants->{$key} // '';
        return "constant $key: the value is not an integer"
          unless $value =~ /\A(?:0|-?[1-9][0-9]{0,8})\z/ and !ref $value;
    }

    my $attributes = $data->{attributes} || {};
    for my $key ( sort keys %$attributes ) {
        my $attr = $attributes->{$key};
        return "invalid attribute name '$key'" unless $key =~ $name;
        return "attribute $key: not an object" unless ref $attr eq 'HASH';
        my $type = $attr->{type} // 'text';
        return "attribute $key: type: not a name" unless $type =~ $name;
        for my $field ( grep { defined $attr->{$_} } qw(test keyTest) ) {
            my $re = $attr->{$field};
            return "attribute $key: $field: not a string" if ref $re;
            return "attribute $key: $field: variable, code or unsupported"
              . ' sequence in the regexp'
              unless $re =~ $regexp;
            return "attribute $key: $field: invalid regexp"
              unless eval { no warnings 'regexp'; qr/$re/ };
        }
        push @texts,
          map { [ "attribute $key: $_", $attr->{$_} ] }
          qw(default select msgFail keyMsgFail help get template);
    }

    my $ctrees = $data->{ctrees} || {};
    my @specs  = ( [ 'tree', $data->{tree} ] );
    for my $key ( sort keys %$ctrees ) {
        return "invalid ctree name '$key'" unless $key =~ $name;
        push @specs, [ "ctree $key", $ctrees->{$key} ];
    }
    my @nodes;    # [ description, list ]
    for (@specs) {
        my ( $where, $spec ) = @$_;
        for ( grep { $_ } ref $spec eq 'ARRAY' ? @$spec : $spec ) {
            return "$where: not an object" unless ref $_ eq 'HASH';
            push @nodes, [ $where, $_->{nodes} ] if $_->{nodes};
        }
    }
    while ( my $item = shift @nodes ) {
        my ( $where, $list ) = @$item;
        return "$where: the list of nodes is not an array"
          unless ref $list eq 'ARRAY';
        for my $node (@$list) {
            if ( ref $node ne 'HASH' ) {
                my $leaf = $node // '';
                return "$where: invalid leaf '$leaf'"
                  unless $leaf =~ /\A\*?(.*)\z/s and "$1" =~ $name;
                next;
            }
            my $title = $node->{title} // '';
            return "$where: invalid node title '$title'"
              unless $title =~ $name;
            for my $field ( grep { $node->{$_} } qw(form nodes_filter) ) {
                my $value = $node->{$field};
                return "$where: node $title: $field: not a name"
                  unless $value =~ $name;
            }
            push @texts, [ "$where: node $title: help", $node->{help} ];
            push @nodes, map { [ "$where: node $title", $_ ] }
              grep { $_ } map { $node->{$_} } qw(nodes nodes_cond group);
        }
    }

    my $auth = $data->{authPlugin};
    for my $entry ( ref $auth eq 'ARRAY' ? @$auth : $auth ) {
        push @texts, [ 'authPlugin', { k => $entry->{k}, v => $entry->{v} } ]
          if ref $entry eq 'HASH';
    }

    my @written = @texts;
    while ( my $item = shift @texts ) {
        my ( $where, $value ) = @$item;
        if ( ref $value eq 'HASH' ) {
            push @texts, map { [ $where, $_ ], [ $where, $value->{$_} ] }
              sort keys %$value;
        }
        elsif ( ref $value eq 'ARRAY' ) {
            push @texts, map { [ $where, $_ ] } @$value;
        }
        elsif ( ref $value ) {
            return "$where: boolean, use 0 or 1";
        }
        elsif ( defined $value and $value !~ $text ) {
            return "$where: line break, control character, double quote,"
              . ' backslash or __KEY__ in a text';
        }
    }

    # Manager::Build removes the quotes of some booleans and numbers. The values
    # of a default hash become a list there, but not its sub-hashes
    for (@written) {
        my ( $where, $value ) = @$_;
        $value = [ { map { $_ => undef } keys %$value }, values %$value ]
          if $where =~ /: default\z/ and ref $value eq 'HASH';
        my $written = $json->encode($value);
        $written =~ s/"(true|false)"/$1/sg;
        $written =~ s/:\s*"(\d+)"\s*(["\}])/:$1$2/sg;
        return "$where: 'true' or 'false' as a key, or number with leading"
          . ' zeros or non-ASCII digits'
          unless eval { $json->decode($written); 1 };
    }
    return;
}

# Install files from extracted plugin directory
# Returns (success, error_or_files_list)
sub installFiles {
    my ( $self, $plugin_dir, $meta ) = @_;

    my @installed_files;
    my @warnings;

    for my $src_dir ( sort keys %DIR_MAP ) {
        my $src_path = "$plugin_dir/$src_dir";
        next unless -d $src_path;

        # Determine destination
        my $dest;
        if ( $src_dir eq 'manager-overrides' ) {
            $dest = $self->{managerOverridesDir};
        }
        elsif ( $src_dir eq 'autoload' ) {
            $dest = $self->{autoloadDir};
        }
        else {
            my $ref = $DIR_MAP{$src_dir};
            $dest = $$ref;
        }

        # Skip if placeholder not replaced (component not installed)
        if ( $dest =~ /^__.*__$/ ) {
            push @warnings,
              "Skipping $src_dir: destination not configured ($dest)";
            next;
        }

        # Create destination if needed (small dedicated dirs)
        if ( ( $src_dir eq 'manager-overrides' or $src_dir eq 'autoload' )
            && !-d $dest )
        {
            eval { make_path( $dest, { mode => 0755 } ) };
            if ($@) {
                push @warnings, "Skipping $src_dir: cannot create $dest: $@";
                next;
            }
        }

        # Skip if destination doesn't exist
        unless ( -d $dest ) {
            push @warnings,
              "Skipping $src_dir: destination directory does not exist ($dest)";
            next;
        }

        # Copy files
        my ( $ok, $files, $err ) = $self->_copyTree( $src_path, $dest );
        unless ($ok) {

            # Rollback already installed files
            $self->removeFiles( \@installed_files );
            return ( 0, "Failed to install $src_dir: $err" );
        }
        push @installed_files, @$files;
    }

    # Print warnings
    for my $w (@warnings) {
        print "  $w\n";
    }

    # Merge portal translations (additive JSON merge)
    my $tr_src = "$plugin_dir/portal-translations";
    if ( -d $tr_src ) {
        my $tr_dest = "$DEFAULT_PORTALSTATICDIR/languages";
        if ( -d $tr_dest ) {
            my ( $ok, $files, $err ) =
              $self->_mergeTranslations( $tr_src, $tr_dest );
            unless ($ok) {
                push @warnings, "Failed to merge translations: $err";
            }
            else {
                push @installed_files, @$files;
            }
        }
        else {
            push @warnings,
              "Skipping portal-translations: $tr_dest does not exist";
        }
    }

    return ( 1, \@installed_files );
}

# Copy a directory tree, checking for core file overwrites
# Returns (success, files_list, error)
sub _copyTree {
    my ( $self, $src, $dest ) = @_;

    my @files;

    File::Find::find( {
            wanted => sub {

                # Stop processing if a previous error occurred
                return if $self->{_error};

                my $rel = $File::Find::name;
                $rel =~ s|^\Q$src\E/?||;
                return unless $rel;    # Skip root

                my $src_full  = "$src/$rel";
                my $dest_full = "$dest/$rel";

                # Refuse to follow symlinks
                if ( -l $src_full ) {
                    $self->{_error} = "Refusing to follow symlink: $rel";
                    return;
                }

                if ( -d $src_full ) {

                    # Create directory
                    unless ( -d $dest_full ) {
                        make_path( $dest_full, { mode => 0755 } )
                          or do {
                            $self->{_error} = "Cannot create $dest_full: $!";
                            return;
                          };
                        push @files, $dest_full;
                    }
                }
                else {
                    # Check for core file overwrite
                    if ( -e $dest_full ) {
                        if ( $self->{allowOverwrite} ) {
                            print "  Overwriting existing file: $dest_full\n";
                        }
                        else {
                            $self->{_error} =
"Refusing to overwrite existing file: $dest_full (use --allow-overwrite)";
                            return;
                        }
                    }

                    # Ensure parent directory exists
                    my $parent = dirname($dest_full);
                    unless ( -d $parent ) {
                        make_path( $parent, { mode => 0755 } );
                    }

                    # Copy file
                    copy( $src_full, $dest_full )
                      or do {
                        $self->{_error} = "Cannot copy to $dest_full: $!";
                        return;
                      };

                    chmod 0644, $dest_full;
                    push @files, $dest_full;
                }
            },
            no_chdir => 1,
        },
        $src
    );

    if ( $self->{_error} ) {
        my $err = $self->{_error};
        delete $self->{_error};
        return ( 0, \@files, $err );
    }

    return ( 1, \@files, undef );
}

# Merge translation JSON files: add keys from source that don't exist in target
# Returns (success, files_list, error)
sub _mergeTranslations {
    my ( $self, $src_dir, $dest_dir ) = @_;

    my @files;
    opendir my $dh, $src_dir or return ( 0, [], "Cannot open $src_dir: $!" );
    while ( my $file = readdir $dh ) {
        next unless $file =~ /\.json$/;
        my $src  = "$src_dir/$file";
        my $dest = "$dest_dir/$file";
        next unless -f $dest;    # Only merge into existing language files

        eval {
            open my $fh, '<', $dest or die "Cannot read $dest: $!";
            local $/;
            my $base = JSON::from_json(<$fh>);
            close $fh;

            open $fh, '<', $src or die "Cannot read $src: $!";
            my $ext = JSON::from_json(<$fh>);
            close $fh;

            # Add new keys (don't overwrite existing)
            my $changed = 0;
            for my $k ( keys %$ext ) {
                unless ( exists $base->{$k} ) {
                    $base->{$k} = $ext->{$k};
                    $changed++;
                }
            }

            if ($changed) {
                open $fh, '>', $dest or die "Cannot write $dest: $!";
                print $fh JSON->new->utf8->canonical->indent->encode($base);
                close $fh;
                push @files, $dest;
            }
        };
        if ($@) {
            return ( 0, \@files, "Merge $file failed: $@" );
        }
    }
    closedir $dh;
    return ( 1, \@files, undef );
}

# Remove installed files (for uninstall or rollback)
sub removeFiles {
    my ( $self, $files ) = @_;

    # Remove files in reverse order (deepest first)
    for my $file ( reverse @$files ) {
        if ( -f $file ) {
            unlink $file or warn "Cannot remove $file: $!\n";
        }
        elsif ( -d $file ) {

            # Only remove if empty
            rmdir $file;    # silently fails if not empty, which is fine
        }
    }
}

# Run llng-build-manager-files if available
# Returns (success, message)
sub rebuildManager {
    my ($self) = @_;
    my $plugins_dir = $self->{managerOverridesDir};

    # Find llng-build-manager-files
    my $cmd = _findBuildScript();
    unless ($cmd) {

     # Check if the manager is installed but llng-build-manager-files is missing
        if ( eval { require Lemonldap::NG::Manager; 1 } ) {
            return ( 0,
"llng-build-manager-files not found but the Manager is installed.\n"
                  . "It ships with LemonLDAP::NG >= 2.23.0; on older releases\n"
                  . "manager overrides cannot be applied." );
        }
        return ( 1,
            'llng-build-manager-files not found, skipping manager rebuild' );
    }

    my @args = ($cmd);
    if ( -d $plugins_dir ) {
        push @args, "--plugins-dir=$plugins_dir";
    }

    my $output;
    {
        open my $fh, '-|', @args
          or return ( 0, "Cannot execute $cmd: $!" );
        local $/;
        $output = <$fh>;
        close $fh;
    }
    my $exit = $? >> 8;

    if ( $exit != 0 ) {
        return ( 0, "Manager rebuild failed (exit $exit):\n$output" );
    }

    return ( 1, 'Manager files rebuilt successfully' );
}

# Where LemonLDAP::NG >= 2.23.0 installs llng-build-manager-files (upstream
# replaces __BINDIR__ with this path in its Debian packaging)
my $DEFAULT_BINDIR = '/usr/share/lemonldap-ng/bin';

sub _findBuildScript {
    my $name = 'llng-build-manager-files';

    # linagora-llng-build-manager-files ships the current upstream script
    # under a distinct name, because 2.23.0 to 2.23.3 write the test /
    # keyTest regexps of manager overrides as plain strings instead of qr//,
    # which makes every configuration save fail. Prefer it when installed;
    # the package retires itself once a fixed manager is in place.
    if ( $DEFAULT_BINDIR !~ /^__/ ) {
        my $path = "$DEFAULT_BINDIR/$name-linagora";
        return $path if -x $path;
    }

    # Then the one shipped by LemonLDAP::NG itself
    if ( $DEFAULT_BINDIR !~ /^__/ ) {
        my $path = "$DEFAULT_BINDIR/$name";
        return $path if -x $path;
    }

    # Fallback to PATH
    for my $dir ( split /:/, $ENV{PATH} || '' ) {
        my $path = "$dir/$name";
        return $path if -x $path;
    }
    return undef;
}

1;
