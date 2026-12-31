use warnings;
use Test::More;
use strict;
use IO::String;
use MIME::Base64 qw/encode_base64 decode_base64/;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

ok( my $op = register( 'op', sub { op() } ), 'OP portal' );
my $idpId = login( $op, "french" );

sub jwt_payload {
    my $jwt = shift;
    my ( undef, $body ) = split /\./, $jwt;
    $body =~ tr{-_}{+/};
    $body .= '=' x ( ( 4 - length($body) % 4 ) % 4 );
    return decode_json( decode_base64($body) );
}

sub gm_get {
    my ( $op, $client_id, $grant_id ) = @_;
    return $op->_get(
        "/oauth2/grants/$grant_id",
        accept => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Basic "
              . encode_base64( "$client_id:$client_id", '' ),
        },
    );
}

sub gm_delete {
    my ( $op, $client_id, $grant_id ) = @_;
    return $op->_get(
        "/oauth2/grants/$grant_id",
        accept => 'application/json',
        custom => {
            REQUEST_METHOD     => 'DELETE',
            HTTP_AUTHORIZATION => "Basic "
              . encode_base64( "$client_id:$client_id", '' ),
        },
    );
}

sub par_push {
    my ( $op, $client_id, %params ) = @_;
    my $q = buildForm( { client_id => $client_id, %params } );
    return $op->_post(
        "/oauth2/par",
        IO::String->new($q),
        accept => 'application/json',
        length => length($q),
        custom => {
            HTTP_AUTHORIZATION => "Basic "
              . encode_base64( "$client_id:$client_id", '' ),
        },
    );
}

subtest "Discovery advertises grant_management endpoint and actions" => sub {
    my $res = $op->_get(
        "/.well-known/openid-configuration",
        accept => 'application/json',
    );
    my $json = expectJSON($res);
    ok( $json->{grant_management_endpoint},
        "grant_management_endpoint present" );
    like(
        $json->{grant_management_endpoint},
        qr{/oauth2/grants$},
        "endpoint URL ends with /oauth2/grants"
    );
    is_deeply(
        [ sort @{ $json->{grant_management_actions_supported} || [] } ],
        [qw(create replace update)],
        "supported actions are create/replace/update"
    );
};

subtest "Default authorize (no action) does not emit grant_id" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type => "code",
            scope         => "openid profile",
            client_id     => "rpid",
            state         => "noaction",
            redirect_uri  => "http://client.com/",
        }
    );
    my $token_res =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    ok( !defined $token_res->{grant_id},
        "no grant_id without grant_management_action" );
};

my $created_grant_id;

subtest "action=create emits a fresh grant_id, claim and introspection" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type            => "code",
            scope                    => "openid profile read",
            client_id                => "rpid",
            state                    => "create",
            redirect_uri             => "http://client.com/",
            grant_management_action  => "create",
        }
    );
    my $token_res =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    ok( $token_res->{grant_id}, "grant_id present in token response" );
    $created_grant_id = $token_res->{grant_id};

    my $payload = jwt_payload( $token_res->{access_token} );
    is( $payload->{grant_id}, $created_grant_id,
        "JWT access token carries grant_id claim" );

    my $intro = expectJSON( introspect( $op, "rpid",
            $token_res->{access_token} ) );
    is( $intro->{grant_id}, $created_grant_id,
        "Introspection response carries grant_id" );
};

subtest "GET /oauth2/grants/{id} returns the grant content" => sub {
    my $res = gm_get( $op, "rpid", $created_grant_id );
    is( $res->[0], 200, "Returns 200 OK" );
    my $json = expectJSON($res);
    my @scope_names = map { $_->{scope} } @{ $json->{scopes} || [] };
    is_deeply(
        [ sort @scope_names ],
        [qw(openid profile read)],
        "Grant carries the granted scopes"
    );
};

subtest "action=update merges the new scope into the existing grant" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid profile write",
            client_id               => "rpid",
            state                   => "update",
            redirect_uri            => "http://client.com/",
            grant_management_action => "update",
            grant_id                => $created_grant_id,
        }
    );
    my $token_res =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    is( $token_res->{grant_id}, $created_grant_id,
        "Same grant_id returned after update" );

    my $res = gm_get( $op, "rpid", $created_grant_id );
    my $json = expectJSON($res);
    my @scope_names = map { $_->{scope} } @{ $json->{scopes} || [] };
    is_deeply(
        [ sort @scope_names ],
        [qw(openid profile read write)],
        "Grant scope set is the union (read kept, write added)"
    );
};

subtest "action=replace replaces the scope set entirely" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid admin",
            client_id               => "rpid",
            state                   => "replace",
            redirect_uri            => "http://client.com/",
            grant_management_action => "replace",
            grant_id                => $created_grant_id,
        }
    );
    my $token_res =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    is( $token_res->{grant_id}, $created_grant_id,
        "Same grant_id returned after replace" );

    my $res = gm_get( $op, "rpid", $created_grant_id );
    my $json = expectJSON($res);
    my @scope_names = map { $_->{scope} } @{ $json->{scopes} || [] };
    is_deeply(
        [ sort @scope_names ],
        [qw(admin openid)],
        "Grant scope set is just the new scopes (read/write/profile gone)"
    );
};

sub _refresh {
    my ( $op, $client_id, $rt ) = @_;
    my $q = buildForm( {
            grant_type    => "refresh_token",
            refresh_token => $rt,
    } );
    return $op->_post(
        "/oauth2/token",
        IO::String->new($q),
        accept => 'application/json',
        length => length($q),
        custom => {
            HTTP_AUTHORIZATION => "Basic "
              . encode_base64( "$client_id:$client_id", '' ),
        },
    );
}

subtest "offline_access: grant_id survives a refresh-token grant" => sub {

    # Realistic open-banking shape: long-lived offline refresh token, the
    # client uses it for weeks and the grant_id must keep flowing through
    # every refresh.
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid profile offline_access",
            client_id               => "rpid",
            state                   => "offline-1",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $first =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    ok( $first->{grant_id}, "Initial grant_id present" );
    ok( $first->{refresh_token},
        "offline refresh_token issued" );
    my $offline_grant = $first->{grant_id};

    # Refresh: new AT must still carry the grant_id everywhere.
    my $second = expectJSON( _refresh( $op, "rpid", $first->{refresh_token} ) );
    is( $second->{grant_id}, $offline_grant,
        "Refresh response echoes the SAME grant_id" );

    my $payload = jwt_payload( $second->{access_token} );
    is( $payload->{grant_id}, $offline_grant,
        "Refresh-issued JWT AT carries grant_id" );

    my $intro =
      expectJSON( introspect( $op, "rpid", $second->{access_token} ) );
    is( $intro->{grant_id}, $offline_grant,
        "Refresh-issued AT introspection still carries grant_id" );

    # The grant itself is still there and queryable.
    my $get_res = gm_get( $op, "rpid", $offline_grant );
    is( $get_res->[0], 200,
        "GET on the grant still returns 200 after refreshing" );
};

subtest "DELETE revokes the grant's refresh tokens (GHSA-4q83)" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid offline_access",
            client_id               => "rpid",
            state                   => "revoke-1",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $tok =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    my $gid = $tok->{grant_id};
    my $rt  = $tok->{refresh_token};
    ok( $gid && $rt, "grant_id and offline refresh_token issued" );

    # The refresh token works before revocation (and rotates).
    my $ok_res = _refresh( $op, "rpid", $rt );
    is( $ok_res->[0], 200, "refresh works before revocation" );
    my $rt2 = expectJSON($ok_res)->{refresh_token} || $rt;

    # Revoke the grant.
    my $del = gm_delete( $op, "rpid", $gid );
    is( $del->[0], 204, "DELETE grant returns 204" );

    # The (rotated) refresh token must no longer be honoured, and it must be
    # refused like an unknown refresh token: invalid_grant (RFC 6749 §5.2),
    # not a generic error, so clients can key their re-auth logic on it.
    my $after = _refresh( $op, "rpid", $rt2 );
    is( $after->[0], 400,
        "refresh_token refused once the grant has been revoked" );
    is( from_json( $after->[2]->[0] )->{error}, "invalid_grant",
        "... with error=invalid_grant" );
};

subtest "Refresh session created before the materialized flag keeps it" => sub {
    # A refresh token issued before this version has no `materialized` key in
    # its grant context. restoreOnTokenEndpoint must mark it, or the access
    # token loses its grant_id after an upgrade.
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid offline_access",
            client_id               => "rpid",
            state                   => "old-refresh",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $first =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    my $grant_id = $first->{grant_id};
    ok( $grant_id, "Grant created" );
    ok( $first->{refresh_token}, "Refresh token issued" );

    my $gm = $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};
    my $refresh_session = $gm->oidc->getRefreshToken( $first->{refresh_token} );
    ok( $refresh_session, "Refresh session loaded" );
    my $ctx = $refresh_session->data->{_grant_ctx};
    is( ref($ctx), 'HASH', "Grant context stored on the refresh session" );
    delete $ctx->{materialized};
    $refresh_session->update( { _grant_ctx => $ctx } );

    my $second =
      expectJSON( _refresh( $op, "rpid", $first->{refresh_token} ) );
    is( $second->{grant_id}, $grant_id,
        "Response still echoes the grant_id" );
    is( jwt_payload( $second->{access_token} )->{grant_id}, $grant_id,
        "Access token still carries the grant_id claim" );
};

subtest "Refresh-token rotation preserves grant_id across rotations" => sub {

    # Rotation enabled = each refresh issues a NEW refresh_token. The
    # plugin's storeOnRefresh hook must source from $req->data populated
    # by restoreOnTokenEndpoint, otherwise the new RT is born without
    # grant context and the chain breaks at rotation #2 (regression
    # pattern caught by Copilot on PR #20 / oidc-acr-claims).
    my $op_rot = register( 'op_rot', sub { op_with_rotation() } );
    my $id_rot = login( $op_rot, "french" );

    my $code = codeAuthorize(
        $op_rot, $id_rot,
        {
            response_type           => "code",
            scope                   => "openid profile offline_access",
            client_id               => "rpid",
            state                   => "rot-1",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $first =
      expectJSON( codeGrant( $op_rot, "rpid", $code, "http://client.com/" ) );
    my $rot_grant = $first->{grant_id};
    ok( $rot_grant, "Initial grant_id present (rotation flavor)" );

    # First rotation
    my $second = expectJSON( _refresh( $op_rot, "rpid", $first->{refresh_token} ) );
    isnt( $second->{refresh_token}, $first->{refresh_token},
        "Rotation issued a fresh refresh_token" );
    is( $second->{grant_id}, $rot_grant,
        "After first rotation, grant_id is preserved" );

    # Second rotation — the regression-prone one
    my $third =
      expectJSON( _refresh( $op_rot, "rpid", $second->{refresh_token} ) );
    is( $third->{grant_id}, $rot_grant,
        "After second rotation, grant_id is STILL preserved" );
    my $payload = jwt_payload( $third->{access_token} );
    is( $payload->{grant_id}, $rot_grant,
        "Twice-rotated AT JWT still carries grant_id" );
};

subtest "Subject check: another user cannot update someone else's grant" => sub {

    # User `french` already created/updated/replaced $created_grant_id at
    # this point. Now log in as a different demo user and try to use the
    # same grant_id with action=update — must be rejected.
    my $other_idp = login( $op, "dwho" );
    my $auth_res = authorize(
        $op, $other_idp,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "wrong-user",
            redirect_uri            => "http://client.com/",
            grant_management_action => "update",
            grant_id                => $created_grant_id,
        }
    );
    expectPortalError( $auth_res, 24,
        "Cross-subject update is rejected (security)" );
};

subtest "grant_management_action is refused outside the code flow" => sub {
    # The grant is only materialized on the code flow. On implicit and hybrid
    # flows the action used to be accepted and never applied, and the
    # grant_id of the request (possibly another user's) reached the token.
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "gm-code",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $grant_id =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) )
      ->{grant_id};
    ok( $grant_id, "Grant created on the code flow" );

    for my $response_type ( "id_token token", "code id_token token" ) {
        my $res = authorize(
            $op, $idpId,
            {
                response_type           => $response_type,
                scope                   => "openid",
                client_id               => "rpid",
                state                   => "outside-code",
                nonce                   => "n",
                redirect_uri            => "http://client.com/",
                grant_management_action => "replace",
                grant_id                => $grant_id,
            }
        );
        expectPortalError( $res, 24, "$response_type: action refused" );
    }

    # create is refused too: it would mint a grant the plugin cannot apply.
    my $res = authorize(
        $op, $idpId,
        {
            response_type           => "id_token token",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "outside-code-create",
            nonce                   => "n",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    expectPortalError( $res, 24, "implicit create refused" );

    # The refused requests must not have changed the grant.
    my $json = expectJSON( gm_get( $op, "rpid", $grant_id ) );
    is_deeply(
        [ sort map { $_->{scope} } @{ $json->{scopes} || [] } ],
        [qw(openid)],
        "Grant unchanged by the refused requests"
    );
};

subtest "Public client: the grant endpoint requires an authentication" => sub {
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid_pub",
            state                   => "pub-create",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $grant_id = expectJSON(
        codeGrantNoSecret( $op, "rpid_pub", $code, "http://client.com/" ) )
      ->{grant_id};
    ok( $grant_id, "Public client got a grant_id" );

    for my $method (qw(GET DELETE)) {
        my $res = $op->_get(
            "/oauth2/grants/$grant_id",
            method => $method,
            accept => 'application/json',
            query  => 'client_id=rpid_pub',
        );
        ok( $res->[0] == 400 || $res->[0] == 401,
            "$method with a client_id alone is refused" )
          or explain( $res->[0], '400 or 401' );

        $res = $op->_get(
            "/oauth2/grants/$grant_id",
            method => $method,
            accept => 'application/json',
            custom => {
                HTTP_AUTHORIZATION => "Basic "
                  . encode_base64( "rpid_pub:anything", '' ),
            },
        );
        ok( $res->[0] == 400 || $res->[0] == 401,
            "$method with a wrong client secret is refused" )
          or explain( $res->[0], '400 or 401' );

        # The core reports tls_client_auth for any certificate, but only
        # verifies it for a confidential client.
        $res = $op->_get(
            "/oauth2/grants/$grant_id",
            method => $method,
            accept => 'application/json',
            query  => 'client_id=rpid_pub',
            custom => { SSL_CLIENT_S_DN => 'CN=anything' },
        );
        ok( $res->[0] == 400 || $res->[0] == 401,
            "$method with a certificate is refused for a public client" )
          or explain( $res->[0], '400 or 401' );
    }

    # The refusals did not remove the grant, and a registered secret is a
    # real authentication for a public client.
    is( gm_get( $op, "rpid_pub", $grant_id )->[0], 200,
        "Correct client secret accepted for a public client" );

    # Another client still sees the grant as owned by someone else (a
    # removed grant would be a 404).
    is( gm_get( $op, "rpid", $grant_id )->[0], 403,
        "Grant still exists and belongs to rpid_pub" );
};

subtest "A refused RAR detail is not recorded in the grant" => sub {
    # oidc-grant-management materializes the grant in oidcGenerateCode, like
    # oidc-rar applies its per-RP rules. With the former loaded first, the
    # grant used to record details that the RAR rule then refused.
    my $op_gr = register( 'op_gm_rar', sub { op_gm_rar() } );
    my $id_gr = login( $op_gr, "french" );

    my $small = encode_json( [ {
            type             => "payment_initiation",
            instructedAmount => { currency => "EUR", amount => "10.00" },
    } ] );
    my $code = codeAuthorize(
        $op_gr, $id_gr,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid_rar",
            state                   => "rar-1",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
            authorization_details   => $small,
        }
    );
    my $grant_id =
      expectJSON( codeGrant( $op_gr, "rpid_rar", $code, "http://client.com/" ) )
      ->{grant_id};
    ok( $grant_id, "Grant created with the accepted detail" );

    my $big = encode_json( [ {
            type             => "payment_initiation",
            instructedAmount => { currency => "EUR", amount => "9999.00" },
    } ] );
    my $res = authorize(
        $op_gr, $id_gr,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid_rar",
            state                   => "rar-2",
            redirect_uri            => "http://client.com/",
            grant_management_action => "update",
            grant_id                => $grant_id,
            authorization_details   => $big,
        }
    );
    expectPortalError( $res, 24, "RAR rule refuses the update" );

    my $json = expectJSON( gm_get( $op_gr, "rpid_rar", $grant_id ) );
    is_deeply(
        [ map { $_->{instructedAmount}->{amount} }
              @{ $json->{authorization_details} || [] } ],
        ["10.00"],
        "The refused detail is not recorded in the grant"
    );

    # `update` without authorization_details keeps them, `replace` drops them
    for ( [ update => 1 ], [ replace => 0 ] ) {
        my ( $action, $kept ) = @$_;
        $code = codeAuthorize(
            $op_gr, $id_gr,
            {
                response_type           => "code",
                scope                   => "openid",
                client_id               => "rpid_rar",
                state                   => "rar-$action",
                redirect_uri            => "http://client.com/",
                grant_management_action => $action,
                grant_id                => $grant_id,
            }
        );
        $json = expectJSON( gm_get( $op_gr, "rpid_rar", $grant_id ) );
        is( scalar @{ $json->{authorization_details} || [] },
            $kept, "Details after $action without authorization_details" );
    }
    ok( !exists $json->{authorization_details}, "... the field is absent" );

    # Non-ASCII details come back as they were, and are not added twice
    my $note = "\x{263a}\x{e9}";
    for my $action (qw(replace update)) {
        codeAuthorize(
            $op_gr, $id_gr,
            {
                response_type           => "code",
                scope                   => "openid",
                client_id               => "rpid_rar",
                state                   => "rar-utf8",
                redirect_uri            => "http://client.com/",
                grant_management_action => $action,
                grant_id                => $grant_id,
                authorization_details   => JSON->new->ascii->encode( [ {
                    type             => "payment_initiation",
                    instructedAmount => { currency => "EUR", amount => "1" },
                    note             => $note,
                } ] ),
            }
        );
        my $res = gm_get( $op_gr, "rpid_rar", $grant_id );
        my $got =
          JSON->new->utf8->decode( $res->[2]->[0] )->{authorization_details};
        is( scalar @{ $got || [] }, 1, "$action: one detail" );
        ok( ( $got->[0]->{note} // '' ) eq $note, "$action: same characters" );
    }
};

subtest "PAR: the pushed action is applied whatever the plugin order" => sub {
    for my $order (qw(gm_first par_first)) {
        my $op_p = register( "op_gm_par_$order", sub { op_with_par($order) } );
        my $id_p = login( $op_p, "french" );

        # The action is pushed, not on the browser side.
        my $res = par_push(
            $op_p, "rpid_par",
            response_type           => "code",
            scope                   => "openid",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
            state                   => "par1",
        );
        is( $res->[0], 201, "$order: PAR push with an action accepted" );
        my $uri = from_json( $res->[2]->[0] )->{request_uri};

        # A value added to the browser parameters must not break it.
        my $code = codeAuthorize(
            $op_p, $id_p,
            {
                client_id               => "rpid_par",
                request_uri             => $uri,
                grant_management_action => "merge",
            }
        );
        my $tok = expectJSON(
            codeGrant( $op_p, "rpid_par", $code, "http://client.com/" ) );
        ok( $tok->{grant_id}, "$order: the pushed action creates the grant" );

        # required mode: the action only exists in the pushed request, so the
        # hook must not refuse the browser-side request before resolution.
        $res = par_push(
            $op_p, "rpid_par_strict",
            response_type           => "code",
            scope                   => "openid",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        );
        is( $res->[0], 201, "$order: strict PAR push accepted" );
        $uri = from_json( $res->[2]->[0] )->{request_uri};
        $code = codeAuthorize(
            $op_p, $id_p,
            {
                client_id   => "rpid_par_strict",
                request_uri => $uri,
            }
        );
        $tok = expectJSON(
            codeGrant( $op_p, "rpid_par_strict", $code, "http://client.com/" )
        );
        ok( $tok->{grant_id}, "$order: required mode reads the pushed action" );

        # A front-channel action is ignored for a pushed request.
        $res = par_push(
            $op_p, "rpid_par",
            response_type => "code",
            scope         => "openid",
            redirect_uri  => "http://client.com/",
        );
        is( $res->[0], 201, "$order: PAR push without action accepted" );
        $uri = from_json( $res->[2]->[0] )->{request_uri};
        $code = codeAuthorize(
            $op_p, $id_p,
            {
                client_id               => "rpid_par",
                request_uri             => $uri,
                grant_management_action => "create",
            }
        );
        $tok = expectJSON(
            codeGrant( $op_p, "rpid_par", $code, "http://client.com/" ) );
        ok( !$tok->{grant_id}, "$order: front-channel action ignored" );

        # The action is refused on a pushed implicit request too.
        $res = par_push(
            $op_p, "rpid_par",
            response_type           => "id_token token",
            scope                   => "openid",
            nonce                   => "n",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        );
        is( $res->[0], 201, "$order: implicit PAR push accepted" );
        $uri = from_json( $res->[2]->[0] )->{request_uri};
        my $auth = authorize(
            $op_p, $id_p,
            {
                client_id   => "rpid_par",
                request_uri => $uri,
            }
        );
        expectPortalError( $auth, 24,
            "$order: pushed implicit action refused" );
    }
};

subtest "_mergeRar deduplicates by structural equality" => sub {
    require Lemonldap::NG::Portal::Plugins::OIDCGrantManagement;
    my $existing = [
        { type => "payment_initiation", amount => "100" },
        { type => "account_information", iban => "FR76..." },
    ];
    my $new_entries = [
        { type => "payment_initiation", amount => "100" }, # dup of existing
        { type => "payment_initiation", amount => "200" }, # new
    ];
    my $merged =
      Lemonldap::NG::Portal::Plugins::OIDCGrantManagement::_mergeRar(
        $existing, $new_entries );
    is( scalar(@$merged), 3,
        "Merge keeps 3 entries (existing 2 + 1 new, 1 duplicate dropped)" );
    my @amounts = map { $_->{amount} } grep { $_->{type} eq "payment_initiation" } @$merged;
    is_deeply( [ sort @amounts ], [qw(100 200)],
        "Both payment amounts present, no duplicate of 100" );

    # Boundary: empty existing => returns new
    my $r1 = Lemonldap::NG::Portal::Plugins::OIDCGrantManagement::_mergeRar(
        undef, $new_entries );
    is_deeply( $r1, $new_entries, "Empty existing => returns new verbatim" );

    # Boundary: undef new => returns existing
    my $r2 = Lemonldap::NG::Portal::Plugins::OIDCGrantManagement::_mergeRar(
        $existing, undef );
    is_deeply( $r2, $existing, "Undef new => returns existing verbatim" );
};

subtest "DELETE /oauth2/grants/{id} returns 204 and the grant is gone" => sub {
    my $res = gm_delete( $op, "rpid", $created_grant_id );
    is( $res->[0], 204, "Returns 204 No Content" );

    my $get_after = gm_get( $op, "rpid", $created_grant_id );
    is( $get_after->[0], 404, "GET on deleted grant returns 404" );
    my $json = from_json( $get_after->[2]->[0] );
    is( $json->{error}, "invalid_grant", "error code is invalid_grant" );
};

subtest "Cannot access another client's grant" => sub {

    # Create a grant for rpid
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "owner",
            redirect_uri            => "http://client.com/",
            grant_management_action => "create",
        }
    );
    my $token_res =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    my $someone_grant = $token_res->{grant_id};

    # Try to GET it as a different client
    my $res = gm_get( $op, "rpid_other", $someone_grant );
    is( $res->[0], 403,
        "Returns 403 Forbidden when client doesn't own the grant" );
};

subtest "RP with mode=required rejects authorize without action" => sub {
    my $auth_res = authorize(
        $op, $idpId,
        {
            response_type => "code",
            scope         => "openid",
            client_id     => "rpid_strict",
            state         => "strict",
            redirect_uri  => "http://client.com/",
        }
    );
    expectPortalError( $auth_res, 24,
        "Authorize without grant_management_action is rejected" );
};

subtest "Unknown action is rejected" => sub {
    my $auth_res = authorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "bad",
            redirect_uri            => "http://client.com/",
            grant_management_action => "merge",   # not in v1 supported set
        }
    );
    expectPortalError( $auth_res, 24, "Unknown action is rejected" );
};

subtest "update without grant_id is rejected" => sub {
    my $auth_res = authorize(
        $op, $idpId,
        {
            response_type           => "code",
            scope                   => "openid",
            client_id               => "rpid",
            state                   => "missingid",
            redirect_uri            => "http://client.com/",
            grant_management_action => "update",
        }
    );
    expectPortalError( $auth_res, 24,
        "update without grant_id is rejected" );
};

clean_sessions();
done_testing();

sub op {
    return LLNG::Manager::Test->new( {
            ini => {
                domain                          => 'idp.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                customPlugins                   =>
                  '::Plugins::OIDCGrantManagement',
                issuerDBOpenIDConnectActivation => "1",
                restSessionServer               => 1,

                oidcServiceMetaDataGrantManagementURI => 'grants',
                oidcServiceGrantExpiration            => 3600,

                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowImplicitFlow          => 1,
                oidcServiceAllowHybridFlow            => 1,
                oidcServiceAllowOnlyDeclaredScopes    => 0,
                oidcServiceAllowOffline               => 1,

                oidcRPMetaDataExportedVars => {
                    rp           => { email => "mail", name => "cn" },
                    rp_other     => { email => "mail", name => "cn" },
                    rp_strict    => { email => "mail", name => "cn" },
                    rp_pub       => { email => "mail", name => "cn" },
                },
                oidcRPMetaDataOptions => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName           => "RP",
                        oidcRPMetaDataOptionsClientID              => "rpid",
                        oidcRPMetaDataOptionsClientSecret          => "rpid",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsAllowOffline   => 1,
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                    },
                    rp_other => {
                        oidcRPMetaDataOptionsDisplayName           => "Other RP",
                        oidcRPMetaDataOptionsClientID              => "rpid_other",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_other",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                    },
                    rp_pub => {
                        oidcRPMetaDataOptionsDisplayName           => "Public RP",
                        oidcRPMetaDataOptionsClientID              => "rpid_pub",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_pub",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                        oidcRPMetaDataOptionsPublic                => 1,
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "RS256",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                    },
                    rp_strict => {
                        oidcRPMetaDataOptionsDisplayName           => "Strict",
                        oidcRPMetaDataOptionsClientID              => "rpid_strict",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_strict",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsGrantManagement => 'required',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}

sub op_with_rotation {
    return LLNG::Manager::Test->new( {
            ini => {
                domain                          => 'idp.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                customPlugins                   =>
                  '::Plugins::OIDCGrantManagement',
                issuerDBOpenIDConnectActivation => "1",
                restSessionServer               => 1,

                oidcServiceMetaDataGrantManagementURI => 'grants',
                oidcServiceGrantExpiration            => 3600,

                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowOnlyDeclaredScopes    => 0,
                oidcServiceAllowOffline               => 1,

                oidcRPMetaDataExportedVars =>
                  { rp => { email => "mail", name => "cn" } },
                oidcRPMetaDataOptions => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName           => "RP",
                        oidcRPMetaDataOptionsClientID              => "rpid",
                        oidcRPMetaDataOptionsClientSecret          => "rpid",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsAllowOffline          => 1,
                        oidcRPMetaDataOptionsRefreshTokenRotation  => 1,
                        oidcRPMetaDataOptionsGrantManagement       => 'allowed',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}

sub op_gm_rar {
    return LLNG::Manager::Test->new( {
            ini => {
                domain        => 'idp.com',
                portal        => 'http://auth.op.com/',
                authentication => 'Demo',
                userDB         => 'Same',
                # Grant management first: it must not record a detail that
                # oidc-rar refuses when its own hook runs afterwards.
                customPlugins =>
                  '::Plugins::OIDCGrantManagement, '
                  . '::Plugins::OIDCRichAuthRequest',
                issuerDBOpenIDConnectActivation => "1",
                restSessionServer               => 1,

                oidcServiceMetaDataGrantManagementURI => 'grants',
                oidcServiceGrantExpiration            => 3600,

                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowOnlyDeclaredScopes    => 0,

                oidcRPMetaDataExportedVars =>
                  { rp_rar => { email => "mail", name => "cn" } },
                oidcRPMetaDataOptions => {
                    rp_rar => {
                        oidcRPMetaDataOptionsDisplayName           => "RAR RP",
                        oidcRPMetaDataOptionsClientID              => "rpid_rar",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_rar",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                        oidcRPMetaDataOptionsAuthorizationDetailsEnabled => 1,
                        oidcRPMetaDataOptionsAuthorizationDetailsTypes =>
                          'payment_initiation',
                        # Only allow payments up to 50 EUR
                        oidcRPMetaDataOptionsAuthorizationDetailsRules =>
                          '{"payment_initiation": "$detail->{instructedAmount}->{amount} <= 50"}',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}

sub op_with_par {
    my ($order) = @_;
    my $plugins =
        $order eq 'gm_first'
      ? '::Plugins::OIDCGrantManagement, ::Plugins::OIDCPushedAuthRequest'
      : '::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCGrantManagement';
    return LLNG::Manager::Test->new( {
            ini => {
                domain        => 'idp.com',
                portal        => 'http://auth.op.com/',
                authentication => 'Demo',
                userDB         => 'Same',
                customPlugins  => $plugins,
                issuerDBOpenIDConnectActivation => "1",
                restSessionServer               => 1,

                oidcServiceMetaDataGrantManagementURI => 'grants',
                oidcServiceGrantExpiration            => 3600,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,

                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowImplicitFlow          => 1,
                oidcServiceAllowOnlyDeclaredScopes    => 0,

                oidcRPMetaDataExportedVars => {
                    rp_par        => { email => "mail", name => "cn" },
                    rp_par_strict => { email => "mail", name => "cn" },
                },
                oidcRPMetaDataOptions => {
                    rp_par => {
                        oidcRPMetaDataOptionsDisplayName           => "PAR RP",
                        oidcRPMetaDataOptionsClientID              => "rpid_par",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_par",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsPAR             => 'allowed',
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                    },
                    rp_par_strict => {
                        oidcRPMetaDataOptionsDisplayName           => "PAR strict",
                        oidcRPMetaDataOptionsClientID              => "rpid_par_strict",
                        oidcRPMetaDataOptionsClientSecret          => "rpid_par_strict",
                        oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                        oidcRPMetaDataOptionsAccessTokenJWT        => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://client.com/',
                        oidcRPMetaDataOptionsPAR             => 'allowed',
                        oidcRPMetaDataOptionsGrantManagement => 'required',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}
