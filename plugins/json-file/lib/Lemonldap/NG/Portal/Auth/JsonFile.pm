## @file
# JSON file authentication backend
# Development/test only - NOT for production use

## @class
# Authenticate users against a JSON file.
# Inherits from Demo authentication backend.
#
# Requires UserDB::JsonFile to be loaded (userDB = JsonFile or Same, or a
# JsonFile entry of Choice / Combination). Passwords are shared by
# UserDB::JsonFile through package variables and checked at authenticate
# time: the portal userDB object may be a wrapper, so it is not used.
package Lemonldap::NG::Portal::Auth::JsonFile;

use strict;
use Mouse;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK PE_BADCREDENTIALS);

extends 'Lemonldap::NG::Portal::Auth::Demo';

our $VERSION = '0.1.0';

sub init {
    my ($self) = @_;

    # Refuse a userDB that can never be JsonFile. Whether UserDB::JsonFile
    # is really loaded cannot be checked here (behind Choice, auth modules
    # are loaded before userDB ones): authenticate() checks it.
    my $userDB = $self->conf->{userDB} // '';
    unless ( $userDB =~ /^(?:JsonFile|Same|Choice|Combination)$/ ) {
        $self->logger->error( "Auth::JsonFile requires userDB to be set to "
              . "'JsonFile', 'Same', 'Choice' or 'Combination'" );
        return 0;
    }

    $self->logger->warn(
        "Using JsonFile authentication backend (development/test only)");

    return $self->Lemonldap::NG::Portal::Auth::_WebForm::init();
}

sub authenticate {
    my ( $self, $req ) = @_;

    unless ($Lemonldap::NG::Portal::UserDB::JsonFile::loaded) {
        $self->logger->error("Auth::JsonFile: UserDB::JsonFile is not loaded");
        return PE_BADCREDENTIALS;
    }

    my $password =
      $Lemonldap::NG::Portal::UserDB::JsonFile::passwords{ $req->{user} };
    unless ( defined $password && $password eq $req->data->{password} ) {
        $self->userLogger->warn("Bad password for $req->{user}");
        $self->setSecurity($req);
        return PE_BADCREDENTIALS;
    }

    return PE_OK;
}

1;
