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

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.service.DataClientService;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.plugins.oauth2.web.CallbackHandler;
import fr.paris.lutece.portal.service.util.CdiHelper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * CDI producer of the OAuth2 callback handler of the admin authentication (formerly the Spring bean
 * adminauthenticationoauth2.callbackHandler). The server, client and JWT parser are CDI beans of plugin-oauth2, given by
 * their names in adminauthenticationoauth2.properties.
 */
@ApplicationScoped
public class AdminOauth2CallbackHandlerBeansProducer
{
    public static final String HANDLER_NAME = "adminOauth2Handler";

    private static final String PROPERTY_PREFIX = "adminauthenticationoauth2.callbackHandler.";
    // Same defaults as the v7 Spring bean: the front office server and client of plugin-oauth2
    private static final String DEFAULT_SERVER = "oauth2.server";
    private static final String DEFAULT_CLIENT = "oauth2.client";

    @Inject
    private DataClientService _dataClientService;

    @Inject
    private TokenService _tokenService;

    /**
     * Default constructor for CDI
     */
    public AdminOauth2CallbackHandlerBeansProducer( )
    {
        // Default constructor
    }

    /**
     * Produces the callback handler of the admin authentication
     *
     * @param strHandlerName
     *            The handler name
     * @param strServerBeanName
     *            The CDI name of the AuthServerConf bean
     * @param strClientBeanName
     *            The CDI name of the AuthClientConf bean
     * @param strJwtParserBeanName
     *            The CDI name of the JWTParser bean
     * @param isDefault
     *            True if this is the default handler
     * @return The CallbackHandler instance
     */
    @Produces
    @ApplicationScoped
    @Named( "adminauthenticationoauth2.callbackHandler" )
    public CallbackHandler produceCallbackHandler(
            @ConfigProperty( name = PROPERTY_PREFIX + "handlerName", defaultValue = HANDLER_NAME ) String strHandlerName,
            @ConfigProperty( name = PROPERTY_PREFIX + "server", defaultValue = DEFAULT_SERVER ) String strServerBeanName,
            @ConfigProperty( name = PROPERTY_PREFIX + "client", defaultValue = DEFAULT_CLIENT ) String strClientBeanName,
            @ConfigProperty( name = PROPERTY_PREFIX + "jwtParser", defaultValue = "oauth2.jjwtJWTParser" ) String strJwtParserBeanName,
            @ConfigProperty( name = PROPERTY_PREFIX + "default", defaultValue = "false" ) boolean isDefault )
    {
        return new CallbackHandler( strHandlerName, CdiHelper.getReference( AuthServerConf.class, strServerBeanName ),
                CdiHelper.getReference( AuthClientConf.class, strClientBeanName ), CdiHelper.getReference( JWTParser.class, strJwtParserBeanName ),
                isDefault, _dataClientService, _tokenService );
    }
}
