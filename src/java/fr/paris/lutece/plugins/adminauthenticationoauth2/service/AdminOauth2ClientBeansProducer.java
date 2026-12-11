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

import org.eclipse.microprofile.config.inject.ConfigProperty;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.portal.service.util.AppLogService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Named;

/**
 * CDI producer of the OAuth2 client configuration dedicated to the back office authentication
 * (replaces the v7 Spring bean adminauthenticationoauth2.client that sites declared in their context override).
 * Configured with the adminauthenticationoauth2.client.* properties, like plugin-oauth2 does for oauth2.client.
 */
@ApplicationScoped
public class AdminOauth2ClientBeansProducer
{
    public static final String BEAN_NAME = "adminauthenticationoauth2.client";
    private static final String PROPERTY_PREFIX = BEAN_NAME + ".";

    /**
     * Produces the back office OAuth2 client configuration bean
     *
     * @param clientId
     *            The OAuth2 client ID
     * @param clientSecret
     *            The OAuth2 client secret
     * @param isPublic
     *            Whether the client is public
     * @param isPkce
     *            Whether PKCE is enabled
     * @param redirectUri
     *            The OAuth2 client redirect URI
     * @param postLogoutRedirectUri
     *            The OAuth2 client post logout redirect URI
     * @return The AuthClientConf instance
     */
    @Produces
    @ApplicationScoped
    @Named( BEAN_NAME )
    public AuthClientConf produceAuthClientConf( @ConfigProperty( name = PROPERTY_PREFIX + "clientId" ) Optional<String> clientId,
            @ConfigProperty( name = PROPERTY_PREFIX + "clientSecret" ) Optional<String> clientSecret,
            @ConfigProperty( name = PROPERTY_PREFIX + "public", defaultValue = "false" ) boolean isPublic,
            @ConfigProperty( name = PROPERTY_PREFIX + "pkce", defaultValue = "false" ) boolean isPkce,
            @ConfigProperty( name = PROPERTY_PREFIX + "redirectUri" ) Optional<String> redirectUri,
            @ConfigProperty( name = PROPERTY_PREFIX + "postLogoutRedirectUri" ) Optional<String> postLogoutRedirectUri )
    {
        if ( clientId.filter( s -> !s.isBlank( ) ).isEmpty( ) )
        {
            AppLogService.error( "{} : the client id is not set ({}clientId), the back office OAuth2 authentication will fail if this client is used",
                    BEAN_NAME, PROPERTY_PREFIX );
        }

        return new AuthClientConf( clientId.orElse( "" ), clientSecret.orElse( "" ), redirectUri.orElse( "" ), isPublic, isPkce,
                postLogoutRedirectUri.orElse( "" ) );
    }
}
