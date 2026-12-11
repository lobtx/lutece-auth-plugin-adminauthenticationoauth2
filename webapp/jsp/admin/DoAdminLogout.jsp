<%@ page errorPage="ErrorPage.jsp" %>
<jsp:include page="AdminHeaderSessionLess.jsp" />

${ pageContext.response.sendRedirect( oauth2AuthenticationJspBean.doLogout( pageContext.request )) }

<%@ include file="AdminFooter.jsp" %>
