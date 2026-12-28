package ch.jacem.for_keycloak.email_otp_authenticator;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.util.HashMap;
import java.util.Map;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.common.ClientConnection;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import ch.jacem.for_keycloak.email_otp_authenticator.helpers.ConfigHelper;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class EmailOtpPasswordlessFormAuthenticatorTest {

    private EmailOtpPasswordlessFormAuthenticator authenticator;

    @Mock private AuthenticationFlowContext context;
    @Mock private KeycloakSession session;
    @Mock private RealmModel realm;
    @Mock private UserProvider userProvider;
    @Mock private AuthenticationSessionModel authenticationSession;
    @Mock private EventBuilder eventBuilder;
    @Mock private LoginFormsProvider forms;
    @Mock private HttpRequest httpRequest;
    @Mock private AuthenticationExecutionModel execution;
    @Mock private Response response;
    @Mock private SingleUseObjectProvider singleUseObjects;
    @Mock private ClientConnection connection;
    @Mock private KeycloakContext keycloakContext;
    @Mock private EmailTemplateProvider emailTemplateProvider;

    @BeforeEach
    void setUp() {
        this.authenticator = new EmailOtpPasswordlessFormAuthenticator();

        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(context.getAuthenticationSession()).thenReturn(authenticationSession);
        when(context.getEvent()).thenReturn(eventBuilder);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(context.getExecution()).thenReturn(execution);
        when(execution.getId()).thenReturn("execution-id");
        when(context.form()).thenReturn(forms);
        when(forms.setExecution(anyString())).thenReturn(forms);
        when(forms.setError(anyString(), any(Object[].class))).thenReturn(forms);
        when(forms.createLoginUsernamePassword()).thenReturn(response);
        when(forms.createForm(anyString())).thenReturn(response);
        when(eventBuilder.event(any(EventType.class))).thenReturn(eventBuilder);
        when(eventBuilder.user(nullable(UserModel.class))).thenReturn(eventBuilder);
        when(eventBuilder.detail(anyString(), anyString())).thenReturn(eventBuilder);

        when(session.users()).thenReturn(userProvider);
        when(session.singleUseObjects()).thenReturn(singleUseObjects);
        when(session.getProvider(EmailTemplateProvider.class)).thenReturn(emailTemplateProvider);
        when(session.getContext()).thenReturn(keycloakContext);
        when(emailTemplateProvider.setRealm(realm)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setUser(any())).thenReturn(emailTemplateProvider);

        when(realm.getId()).thenReturn("realm-id");
        when(realm.isRememberMe()).thenReturn(false);
        when(realm.isBruteForceProtected()).thenReturn(false);
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);

        // default: both limiters allow the request
        when(singleUseObjects.putIfAbsent(anyString(), anyLong())).thenReturn(true);

        // default config: unlimited per-email, and per-IP limit disabled would need a config;
        // the factory defaults (10) apply with null config, and putIfAbsent lets them pass
    }

    private MultivaluedMap<String, String> emailForm(String email) {
        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add("username", email);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        return formData;
    }

    private MultivaluedMap<String, String> codeForm(String code) {
        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add("email-otp", code);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        return formData;
    }

    private void withStoredCode(String code, String createdAt) {
        Map<String, String> notes = new HashMap<>();
        when(authenticationSession.getAuthNote(anyString())).thenAnswer(inv -> notes.get(inv.getArgument(0)));
        doAnswer(inv -> {
            notes.put(inv.getArgument(0), inv.getArgument(1));
            return null;
        }).when(authenticationSession).setAuthNote(anyString(), anyString());
        if (code != null) {
            notes.put(EmailOtpPasswordlessFormAuthenticator.AUTH_NOTE_OTP_KEY, code);
            notes.put(EmailOtpPasswordlessFormAuthenticator.AUTH_NOTE_OTP_CREATED_AT, createdAt);
        }
    }

    @Test
    @DisplayName("email step: unknown email sends a code and creates no user")
    void unknownEmailAddressSendsCodeWithoutCreatingUser() throws Exception {
        String email = "brand-new@example.com";
        withStoredCode(null, null);
        emailForm(email);

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.findUserByNameOrEmail(session, realm, email)).thenReturn(null);

            this.authenticator.action(context);

            verify(userProvider, never()).addUser(any(), anyString());
            verify(emailTemplateProvider).send(eq("emailOtpSubject"), eq("otp-email.ftl"), anyMap());
            ArgumentCaptor<UserModel> recipient = ArgumentCaptor.forClass(UserModel.class);
            verify(emailTemplateProvider).setUser(recipient.capture());
            assertEquals(email, recipient.getValue().getEmail());
        }
    }

    @Test
    @DisplayName("email step: known email sends a code and sets the user")
    void knownEmailAddressSendsCodeAndSetsUser() throws Exception {
        String email = "known@example.com";
        withStoredCode(null, null);
        emailForm(email);

        UserModel existing = mock(UserModel.class);
        when(existing.isEnabled()).thenReturn(true);

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.findUserByNameOrEmail(session, realm, email)).thenReturn(existing);

            this.authenticator.action(context);

            verify(context).setUser(existing);
            verify(userProvider, never()).addUser(any(), anyString());
            verify(emailTemplateProvider).send(anyString(), anyString(), anyMap());
        }
    }

    @Test
    @DisplayName("email step: non-email input is rejected without lookup, code or account")
    void rejectsNonEmailInput() throws Exception {
        withStoredCode(null, null);
        emailForm("alice");

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            this.authenticator.action(context);

            verify(emailTemplateProvider, never()).send(anyString(), anyString(), anyMap());
            verify(userProvider, never()).addUser(any(), anyString());
        }
    }

    @Test
    @DisplayName("code step: correct code for unknown email creates a verified user")
    void correctCodeCreatesUserAfterVerification() throws Exception {
        String email = "created-later@example.com";
        withStoredCode("ABC234", String.valueOf(System.currentTimeMillis() / 1000));
        when(authenticationSession.getAuthNote(EmailOtpPasswordlessFormAuthenticator.AUTH_NOTE_EMAIL)).thenReturn(email);
        codeForm("ABC234");

        UserModel created = mock(UserModel.class);

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.findUserByNameOrEmail(session, realm, email)).thenReturn(null);
            when(userProvider.addUser(realm, email)).thenReturn(created);

            this.authenticator.action(context);

            verify(userProvider).addUser(realm, email);
            verify(created).setEmail(email);
            verify(created).setEnabled(true);
            verify(created).setEmailVerified(true);
            verify(created).addRequiredAction(UserModel.RequiredAction.UPDATE_PROFILE.toString());
            verify(context).setUser(created);
            verify(eventBuilder).event(EventType.REGISTER);
            verify(context).success(OTPCredentialModel_TYPE());
        }
    }

    @Test
    @DisplayName("code step: correct code for an existing account verifies the email and creates nothing")
    void correctCodeLogsInExistingUserWithoutCreating() {
        String email = "already-here@example.com";
        withStoredCode("XYZ789", String.valueOf(System.currentTimeMillis() / 1000));
        when(authenticationSession.getAuthNote(EmailOtpPasswordlessFormAuthenticator.AUTH_NOTE_EMAIL)).thenReturn(email);
        codeForm("XYZ789");

        UserModel existing = mock(UserModel.class);

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.findUserByNameOrEmail(session, realm, email)).thenReturn(existing);

            this.authenticator.action(context);

            verify(userProvider, never()).addUser(any(), anyString());
            verify(existing).setEmailVerified(true);
            verify(context).setUser(existing);
        }
    }

    @Test
    @DisplayName("code step: wrong code is rejected and creates nothing")
    void wrongCodeIsRejected() {
        String email = "wrong-code@example.com";
        withStoredCode("ABC234", String.valueOf(System.currentTimeMillis() / 1000));
        when(authenticationSession.getAuthNote(EmailOtpPasswordlessFormAuthenticator.AUTH_NOTE_EMAIL)).thenReturn(email);
        codeForm("NOPE99");

        this.authenticator.action(context);

        verify(userProvider, never()).addUser(any(), anyString());
        verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any(Response.class));
    }

    @Test
    @DisplayName("code step: per-IP limit refused: no code, no account")
    void perIpIssuanceLimitRefusesCode() throws Exception {
        String email = "flooder@example.com";
        withStoredCode(null, null);
        emailForm(email);
        when(context.getConnection()).thenReturn(connection);
        when(connection.getRemoteAddr()).thenReturn("203.0.113.9");
        // every IP slot already claimed
        when(singleUseObjects.putIfAbsent(anyString(), anyLong())).thenReturn(false);

        try (var utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.findUserByNameOrEmail(session, realm, email)).thenReturn(null);

            this.authenticator.action(context);

            verify(emailTemplateProvider, never()).send(anyString(), anyString(), anyMap());
            verify(userProvider, never()).addUser(any(), anyString());
        }
    }

    private static String OTPCredentialModel_TYPE() {
        return org.keycloak.models.credential.OTPCredentialModel.TYPE;
    }
}
