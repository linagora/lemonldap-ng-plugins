package Lemonldap::NG::Manager::Build::Tree;

# Used only when LemonLDAP::NG is not installed

sub tree {
    return [ { title => 'generalParameters', nodes => ['authentication'] } ];
}

1;
