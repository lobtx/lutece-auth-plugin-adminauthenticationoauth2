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

import fr.paris.lutece.plugins.adminauthenticationoauth2.business.authentication.AuthDataClient;
import fr.paris.lutece.plugins.adminauthenticationoauth2.business.authentication.AuthDataClientJson;
import fr.paris.lutece.plugins.oauth2.dataclient.AbstractDataClient;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * CDI producer of the OAuth2 data clients of the admin authentication (formerly the Spring beans
 * adminauthenticationoauth2.authDataClient and adminauthenticationoauth2.authDataClientJson)
 */
@ApplicationScoped
public class AdminOauth2DataClientBeansProducer
{
    public static final String DATA_CLIENT_AUTH_DATA = "adminAuthData";
    public static final String DATA_CLIENT_AUTH_DATA_JSON = "adminAuthDataJson";

    private static final String PROPERTY_PREFIX = "adminauthenticationoauth2.dataclient.";
    private static final String SEPARATOR = ",";

    @Inject
    private Oauth2Service _oauth2Service;

    /**
     * Default constructor for CDI
     */
    public AdminOauth2DataClientBeansProducer( )
    {
        // Default constructor
    }

    /**
     * Produces the AuthDataClient bean
     *
     * @param dataServerUri
     *            The data server URI
     * @param tokenMethod
     *            The token method (e.g., HEADER)
     * @param scopes
     *            The scopes as a comma separated string
     * @param isDefault
     *            Whether this is the default data client
     * @return The AuthDataClient instance
     */
    @Produces
    @ApplicationScoped
    @Named( "adminauthenticationoauth2.authDataClient" )
    public AuthDataClient produceAuthDataClient(
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA + ".dataServerUri" ) Optional<String> dataServerUri,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA + ".tokenMethod" ) Optional<String> tokenMethod,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA + ".scopes" ) Optional<String> scopes,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA + ".default", defaultValue = "false" ) boolean isDefault )
    {
        AuthDataClient client = new AuthDataClient( _oauth2Service );
        configure( client, DATA_CLIENT_AUTH_DATA, dataServerUri, tokenMethod, scopes, isDefault );

        return client;
    }

    /**
     * Produces the AuthDataClientJson bean
     *
     * @param dataServerUri
     *            The data server URI
     * @param tokenMethod
     *            The token method (e.g., HEADER)
     * @param scopes
     *            The scopes as a comma separated string
     * @param isDefault
     *            Whether this is the default data client
     * @return The AuthDataClientJson instance
     */
    @Produces
    @ApplicationScoped
    @Named( "adminauthenticationoauth2.authDataClientJson" )
    public AuthDataClientJson produceAuthDataClientJson(
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA_JSON + ".dataServerUri" ) Optional<String> dataServerUri,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA_JSON + ".tokenMethod" ) Optional<String> tokenMethod,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA_JSON + ".scopes" ) Optional<String> scopes,
            @ConfigProperty( name = PROPERTY_PREFIX + DATA_CLIENT_AUTH_DATA_JSON + ".default", defaultValue = "false" ) boolean isDefault )
    {
        AuthDataClientJson client = new AuthDataClientJson( _oauth2Service );
        configure( client, DATA_CLIENT_AUTH_DATA_JSON, dataServerUri, tokenMethod, scopes, isDefault );

        return client;
    }

    /**
     * Sets the configuration of a data client
     *
     * @param client
     *            The data client
     * @param strName
     *            The data client name
     * @param dataServerUri
     *            The data server URI
     * @param tokenMethod
     *            The token method
     * @param scopes
     *            The scopes as a comma separated string
     * @param isDefault
     *            Whether this is the default data client
     */
    private static void configure( AbstractDataClient client, String strName, Optional<String> dataServerUri, Optional<String> tokenMethod,
            Optional<String> scopes, boolean isDefault )
    {
        client.setName( strName );
        dataServerUri.ifPresent( client::setDataServerUri );
        tokenMethod.ifPresent( client::setTokenMethod );

        if ( scopes.isPresent( ) && !scopes.get( ).isBlank( ) )
        {
            Set<String> scopeSet = new HashSet<>( Arrays.asList( scopes.get( ).trim( ).split( "\\s*" + SEPARATOR + "\\s*" ) ) );
            client.setScope( scopeSet );
        }

        client.setDefault( isDefault );
    }
}
