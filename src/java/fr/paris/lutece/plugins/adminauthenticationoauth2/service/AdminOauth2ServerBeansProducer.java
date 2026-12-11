/*
 * Copyright (c) 2002-2023, City of Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.plugins.adminauthenticationoauth2.service;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.portal.service.util.AppLogService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Named;

/**
 * CDI producer of the OAuth2 server configuration dedicated to the back office authentication
 * (replaces the v7 Spring bean adminauthenticationoauth2.server that sites declared in their context override).
 * Configured with the adminauthenticationoauth2.server.* properties, like plugin-oauth2 does for oauth2.server.
 */
@ApplicationScoped
public class AdminOauth2ServerBeansProducer
{
    public static final String BEAN_NAME = "adminauthenticationoauth2.server";
    private static final String PROPERTY_PREFIX = BEAN_NAME + ".";

    /**
     * Produces the back office OAuth2 server configuration bean
     *
     * @param issuer
     *            The OAuth2 issuer URL
     * @param authorizationEndpointUri
     *            The authorization endpoint URI
     * @param tokenEndpointUri
     *            The token endpoint URI
     * @param logoutEndpointUri
     *            The logout endpoint URI
     * @param enableJwtParser
     *            Whether the JWT parser is enabled
     * @param idTokenSignatureAlgorithmNames
     *            The ID token signature algorithm names, separated by commas
     * @param jwksEndpointUri
     *            The JWKS endpoint URI
     * @return The AuthServerConf instance
     */
    @Produces
    @ApplicationScoped
    @Named( BEAN_NAME )
    public AuthServerConf produceAuthServerConf( @ConfigProperty( name = PROPERTY_PREFIX + "issuer" ) Optional<String> issuer,
            @ConfigProperty( name = PROPERTY_PREFIX + "authorizationEndpointUri" ) Optional<String> authorizationEndpointUri,
            @ConfigProperty( name = PROPERTY_PREFIX + "tokenEndpointUri" ) Optional<String> tokenEndpointUri,
            @ConfigProperty( name = PROPERTY_PREFIX + "logoutEndpointUri" ) Optional<String> logoutEndpointUri,
            @ConfigProperty( name = PROPERTY_PREFIX + "enableJwtParser", defaultValue = "false" ) boolean enableJwtParser,
            @ConfigProperty( name = PROPERTY_PREFIX + "iDTokenSignatureAlgorithmNames" ) Optional<String> idTokenSignatureAlgorithmNames,
            @ConfigProperty( name = PROPERTY_PREFIX + "jwksEndpointUri" ) Optional<String> jwksEndpointUri )
    {
        if ( authorizationEndpointUri.filter( s -> !s.isBlank( ) ).isEmpty( ) || tokenEndpointUri.filter( s -> !s.isBlank( ) ).isEmpty( ) )
        {
            AppLogService.error( "{} : the authorization or token endpoint URI is not set ({}authorizationEndpointUri, {}tokenEndpointUri),"
                    + " the back office OAuth2 authentication will fail if this server is used", BEAN_NAME, PROPERTY_PREFIX, PROPERTY_PREFIX );
        }

        Set<String> algorithms = idTokenSignatureAlgorithmNames
                .map( names -> Stream.of( names.split( "," ) ).map( String::trim ).collect( Collectors.toSet( ) ) ).orElse( Set.of( ) );

        return new AuthServerConf( BEAN_NAME, issuer.orElse( "" ), authorizationEndpointUri.orElse( "" ), tokenEndpointUri.orElse( "" ),
                logoutEndpointUri.orElse( "" ), enableJwtParser, algorithms, jwksEndpointUri.orElse( "" ) );
    }
}
