package Lemonldap::NG::Manager::Build::Attributes;

# Used only when LemonLDAP::NG is not installed

sub attributes {
    return { authentication => { type => 'text' } };
}

1;
