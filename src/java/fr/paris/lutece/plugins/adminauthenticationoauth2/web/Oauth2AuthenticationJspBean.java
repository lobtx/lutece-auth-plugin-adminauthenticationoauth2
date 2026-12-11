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
package fr.paris.lutece.plugins.adminauthenticationoauth2.web;

import java.io.Serializable;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import org.apache.commons.lang3.StringUtils;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import fr.paris.lutece.plugins.adminauthenticationoauth2.business.authentication.AdminOauth2User;
import fr.paris.lutece.plugins.adminauthenticationoauth2.service.Oauth2Utils;
import fr.paris.lutece.portal.business.user.AdminUser;
import fr.paris.lutece.portal.service.admin.AdminAuthenticationService;
import fr.paris.lutece.portal.service.security.AccessLogService;
import fr.paris.lutece.portal.service.security.AccessLoggerConstants;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;

@RequestScoped
@Named
public class Oauth2AuthenticationJspBean implements Serializable
{
    private static final long serialVersionUID = 1L;

    // name of the parameter of the logout URL giving the URL to come back to (redirect_uri or post_logout_redirect_uri)
    private static final String PROPERTY_LOGOUT_REDIRECT_PARAMETER = "adminauthenticationoauth2.logout.redirectParameter";
    private static final String DEFAULT_LOGOUT_REDIRECT_PARAMETER = "redirect_uri";
    private static final String PARAMETER_ID_TOKEN_HINT = "id_token_hint";

    @Inject
    private AccessLogService _accessLogService;

    /**
     * Process the logout of user
     *
     * @param request
     *            Http request
     * @return The Jsp URL of the process result
     */
    public String doLogout( HttpServletRequest request )
    {
        // Invalidation of the session
        HttpSession session = request.getSession( );

        AdminUser user = AdminAuthenticationService.getInstance( ).getRegisteredUser( request );

        if ( session != null )
        {
            //Oauth2AdminUserSessionService.getInstance( ).removeAdminUserSession( session.getId( ) );
            AdminAuthenticationService.getInstance( ).unregisterUser( request );
        }

        String strLogoutUrl = buildLogoutUrl( AdminAuthenticationService.getInstance( ).getDoLogoutUrl( ), user,
                AppPathService.getAbsoluteUrl( request, AppPathService.getAdminMenuUrl( ) ) );

        _accessLogService.info( AccessLoggerConstants.EVENT_TYPE_CONNECT, Oauth2Utils.CONSTANT_ACTION_DOLOGOUT, user, null,
                Oauth2Utils.CONSTANT_BO );

        return strLogoutUrl;
    }

    /**
     * Builds the logout URL of the OAuth2 server: adds the redirection to the back office (unless the URL already has one)
     * and the ID token of the user (id_token_hint), so that the server logs out without asking for a confirmation.
     *
     * @param strServerLogoutUrl
     *            The logout URL of the OAuth2 server
     * @param user
     *            The logged out user
     * @param strRedirectUrl
     *            The URL to come back to after the logout
     * @return The logout URL
     */
    static String buildLogoutUrl( String strServerLogoutUrl, AdminUser user, String strRedirectUrl )
    {
        if ( StringUtils.isBlank( strServerLogoutUrl ) )
        {
            return strServerLogoutUrl;
        }

        StringBuilder sbUrl = new StringBuilder( strServerLogoutUrl );

        // redirect_uri (default, as in v7) or post_logout_redirect_uri (OpenID Connect)
        if ( !strServerLogoutUrl.contains( "redirect_uri=" ) && StringUtils.isNotBlank( strRedirectUrl ) )
        {
            String strParameter = AppPropertiesService.getProperty( PROPERTY_LOGOUT_REDIRECT_PARAMETER, DEFAULT_LOGOUT_REDIRECT_PARAMETER );
            appendParameter( sbUrl, strParameter, strRedirectUrl );
        }

        if ( !strServerLogoutUrl.contains( PARAMETER_ID_TOKEN_HINT + "=" ) && user instanceof AdminOauth2User oauth2User
                && oauth2User.getToken( ) != null && StringUtils.isNotBlank( oauth2User.getToken( ).getIdTokenString( ) ) )
        {
            appendParameter( sbUrl, PARAMETER_ID_TOKEN_HINT, oauth2User.getToken( ).getIdTokenString( ) );
        }

        return sbUrl.toString( );
    }

    /**
     * Appends an encoded parameter to an URL, with the right separator
     *
     * @param sbUrl
     *            The URL
     * @param strName
     *            The parameter name
     * @param strValue
     *            The parameter value
     */
    private static void appendParameter( StringBuilder sbUrl, String strName, String strValue )
    {
        sbUrl.append( sbUrl.indexOf( "?" ) < 0 ? '?' : '&' ).append( strName ).append( '=' )
                .append( URLEncoder.encode( strValue, StandardCharsets.UTF_8 ) );
    }

}
