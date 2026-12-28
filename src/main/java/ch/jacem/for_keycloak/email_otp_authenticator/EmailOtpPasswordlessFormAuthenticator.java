package ch.jacem.for_keycloak.email_otp_authenticator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.credential.UserCredentialManager;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

import ch.jacem.for_keycloak.email_otp_authenticator.helpers.ConfigHelper;
import ch.jacem.for_keycloak.email_otp_authenticator.helpers.IssuanceLimiter;

/**
 * Passwordless login: email in, code by mail, account created only after a correct code.
 * The account never exists before the mailbox is proven, so unverified requests
 * cannot bloat the database: they can at most trigger capped code emails.
 */
public class EmailOtpPasswordlessFormAuthenticator extends AbstractUsernameFormAuthenticator {

    public static final String AUTH_NOTE_EMAIL = "for-kc-email-pwless-email";
    public static final String AUTH_NOTE_OTP_KEY = "for-kc-email-otp-key";
    public static final String AUTH_NOTE_OTP_CREATED_AT = "for-kc-email-otp-created-at";

    public static final String EMAIL_FORM_TEMPLATE_NAME = "login-email-passwordless.ftl";
    public static final String OTP_FORM_TEMPLATE_NAME = "login-email-otp.ftl";
    public static final String OTP_FORM_CODE_INPUT_NAME = "email-otp";
    public static final String OTP_FORM_RESEND_ACTION_NAME = "resend-email";

    public static final String OTP_EMAIL_TEMPLATE_NAME = "otp-email.ftl";
    public static final String OTP_EMAIL_SUBJECT_KEY = "emailOtpSubject";

    public static final String EVENT_ERROR_ISSUANCE_LIMIT = "email_otp_issuance_limit";

    public static final String ACR_EMAIL_OTP = "email-otp";

    // the code proves control of the mailbox, so only addresses can be served
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private static final Logger logger = Logger.getLogger(EmailOtpPasswordlessFormAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        // never pre-set: this is the login's first factor
        context.challenge(this.buildEmailForm(context, null, null));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> inputData = context.getHttpRequest().getDecodedFormParameters();

        if (inputData.containsKey(OTP_FORM_RESEND_ACTION_NAME) || inputData.containsKey(OTP_FORM_CODE_INPUT_NAME)) {
            this.codeStep(context, inputData);
        } else {
            this.emailStep(context, inputData);
        }
    }

    private void emailStep(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        String email = inputData.getFirst(AuthenticationManager.FORM_USERNAME);
        if (email == null) email = "";
        email = email.trim();

        if (!EMAIL_PATTERN.matcher(email).matches()) {
            context.getEvent().detail(Details.USERNAME, email).error(Errors.INVALID_EMAIL);
            // a typo is not a credential failure: do not count it towards brute force
            context.challenge(this.buildEmailForm(context, Messages.INVALID_EMAIL, "username"));
            return;
        }

        email = email.toLowerCase();

        UserModel user = null;
        try {
            user = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(), email);
        } catch (ModelDuplicateException mde) {
            if (mde.getDuplicateFieldName() != null && mde.getDuplicateFieldName().equals(UserModel.EMAIL)) {
                setDuplicateUserChallenge(context, Errors.EMAIL_IN_USE, Messages.EMAIL_EXISTS, AuthenticationFlowError.INVALID_USER);
            } else {
                setDuplicateUserChallenge(context, Errors.USERNAME_IN_USE, Messages.USERNAME_EXISTS, AuthenticationFlowError.INVALID_USER);
            }
            return;
        }

        context.getEvent().detail(Details.USERNAME, email);
        context.getAuthenticationSession().setAuthNote(AUTH_NOTE_EMAIL, email);

        if (user != null) {
            if (!this.enabledUser(context, user)) {
                return;
            }
            context.setUser(user);
        }

        boolean issued = this.generateOtp(context, email, user, false);
        context.challenge(
            this.buildOtpForm(context, email, issued ? null : "errorTooManyRequestsEmailOtp", null)
        );
    }

    private void codeStep(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        String email = authenticationSession.getAuthNote(AUTH_NOTE_EMAIL);
        if (email == null || email.isEmpty()) {
            // no email step in this session: start over
            context.challenge(this.buildEmailForm(context, null, null));
            return;
        }

        if (inputData.containsKey(OTP_FORM_RESEND_ACTION_NAME)) {
            int cooldown = EmailOTPFormAuthenticator.effectiveResendCooldown(
                ConfigHelper.getResendCooldownSeconds(context),
                ConfigHelper.getOtpLifetime(context)
            );
            String otpCreatedAt = authenticationSession.getAuthNote(AUTH_NOTE_OTP_CREATED_AT);
            long cooldownRemaining = EmailOTPFormAuthenticator.resendCooldownRemaining(
                cooldown,
                otpCreatedAt,
                System.currentTimeMillis() / 1000
            );

            if (cooldownRemaining == 0 && !this.claimResend(context, cooldown, otpCreatedAt)) {
                cooldownRemaining = cooldown;
            }
            if (cooldownRemaining > 0) {
                context.getEvent().error(EmailOTPFormAuthenticator.EVENT_ERROR_RESEND_COOLDOWN);
                String lang = context.getUser() != null
                    ? context.getSession().getContext().resolveLocale(context.getUser()).getLanguage()
                    : null;
                context.challenge(
                    this.buildOtpForm(context, email, EmailOTPFormAuthenticator.resendCooldownMessageKey(cooldownRemaining, lang), null)
                );
                return;
            }

            boolean issued = this.generateOtp(context, email, context.getUser(), true);
            context.challenge(
                this.buildOtpForm(context, email, issued ? null : "errorTooManyRequestsEmailOtp", null)
            );
            return;
        }

        String otp = inputData.getFirst(OTP_FORM_CODE_INPUT_NAME);
        if (otp == null) {
            context.challenge(this.buildOtpForm(context, email, null, null));
            return;
        }

        String expectedOtp = authenticationSession.getAuthNote(AUTH_NOTE_OTP_KEY);
        if (expectedOtp == null && IssuanceLimiter.isEnabled(ConfigHelper.getIssuanceLimit(context), ConfigHelper.getIssuanceLimitWindowSeconds(context))) {
            boolean issued = this.generateOtp(context, email, context.getUser(), false);
            context.challenge(
                this.buildOtpForm(context, email, issued ? null : "errorTooManyRequestsEmailOtp", null)
            );
            return;
        }

        if (otp.isEmpty() || expectedOtp == null || !MessageDigest.isEqual(
                otp.getBytes(StandardCharsets.UTF_8),
                expectedOtp.getBytes(StandardCharsets.UTF_8))) {
            context.getEvent().user(context.getUser()).error(Errors.INVALID_USER_CREDENTIALS);
            context.failureChallenge(
                AuthenticationFlowError.INVALID_CREDENTIALS,
                this.buildOtpForm(context, email, "errorInvalidEmailOtp", OTP_FORM_CODE_INPUT_NAME)
            );
            return;
        }

        if (this.isOtpExpired(context)) {
            boolean issued = this.generateOtp(context, email, context.getUser(), true);
            if (!issued) {
                context.getEvent().user(context.getUser()).error(Errors.EXPIRED_CODE);
                context.challenge(
                    this.buildOtpForm(context, email, "errorTooManyRequestsEmailOtp", OTP_FORM_CODE_INPUT_NAME)
                );
                return;
            }

            context.getEvent().user(context.getUser()).error(Errors.EXPIRED_CODE);
            context.failureChallenge(
                AuthenticationFlowError.INVALID_CREDENTIALS,
                this.buildOtpForm(context, email, "errorExpiredEmailOtp", OTP_FORM_CODE_INPUT_NAME)
            );
            return;
        }

        // correct code: the mailbox is proven, so the account may exist now
        UserModel user = this.userForVerifiedEmail(context, email);
        authenticationSession.removeAuthNote(AUTH_NOTE_OTP_KEY);

        user.setEmailVerified(true);
        context.setUser(user);
        authenticationSession.setAuthNote("acr", ACR_EMAIL_OTP);
        context.success(OTPCredentialModel.TYPE);
    }

    /**
     * The user for a proven mailbox: the matched account, or a freshly created one.
     */
    private UserModel userForVerifiedEmail(AuthenticationFlowContext context, String email) {
        UserModel user = context.getUser();
        if (user == null) {
            try {
                user = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(), email);
            } catch (ModelDuplicateException e) {
                user = null;
            }
        }
        if (user != null) {
            return user;
        }

        try {
            user = context.getSession().users().addUser(context.getRealm(), email);
        } catch (ModelDuplicateException e) {
            // concurrent login won the race: log in as the existing account
            try {
                user = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(), email);
            } catch (ModelDuplicateException e2) {
                user = null;
            }
            if (user == null) {
                throw e;
            }
            return user;
        }

        user.setEmail(email);
        user.setEnabled(true);
        if (ConfigHelper.isProfileUpdateRequired(context)) {
            user.addRequiredAction(UserModel.RequiredAction.UPDATE_PROFILE.toString());
        }

        logger.infof("Created user %s for verified email in realm %s", user.getId(), context.getRealm().getName());
        context.getEvent().event(EventType.REGISTER).user(user);
        return user;
    }

    /**
     * Makes sure a code is available, generating and emailing a new one if needed.
     * Issuance is capped per email address and per client IP, so unverified
     * requests cannot flood a mailbox or the mail domain.
     *
     * @return false if a new code was needed but a limit refused it; any existing code is then left untouched
     */
    private boolean generateOtp(AuthenticationFlowContext context, String email, UserModel knownUser, boolean forceRegenerate) {
        String existingOtp = context.getAuthenticationSession().getAuthNote(AUTH_NOTE_OTP_KEY);
        if (!forceRegenerate && existingOtp != null && !existingOtp.isEmpty() && !this.isOtpExpired(context)) {
            return true;
        }

        RealmModel realm = context.getRealm();
        SingleUseObjectProvider store = context.getSession().singleUseObjects();
        String ipSlot = null;
        String emailSlot = null;

        int ipLimit = ConfigHelper.getIpIssuanceLimit(context);
        int ipWindow = ConfigHelper.getIpIssuanceWindowSeconds(context);
        if (IssuanceLimiter.isEnabled(ipLimit, ipWindow)) {
            String clientIp = this.getClientIpAddress(context);
            if (clientIp != null) {
                ipSlot = IssuanceLimiter.tryAcquireForKey(store, ipIssuanceKey(realm, clientIp), ipLimit, ipWindow);
                if (ipSlot == null) {
                    logger.debugf("Email OTP per-IP issuance limit reached in realm %s, no code sent", realm.getName());
                    context.getEvent().error(EVENT_ERROR_ISSUANCE_LIMIT);
                    return false;
                }
            }
        }

        int issuanceLimit = ConfigHelper.getIssuanceLimit(context);
        int issuanceWindow = ConfigHelper.getIssuanceLimitWindowSeconds(context);
        if (IssuanceLimiter.isEnabled(issuanceLimit, issuanceWindow)) {
            emailSlot = IssuanceLimiter.tryAcquireForKey(store, emailIssuanceKey(realm, email), issuanceLimit, issuanceWindow);
            if (emailSlot == null) {
                logger.debugf("Email OTP per-email issuance limit reached for a code to %s in realm %s", email, realm.getName());
                context.getEvent().error(EVENT_ERROR_ISSUANCE_LIMIT);
                IssuanceLimiter.release(store, ipSlot);
                return false;
            }
        }

        String alphabet = ConfigHelper.getOtpCodeAlphabet(context);
        int length = ConfigHelper.getOtpCodeLength(context);

        SecureRandom secureRandom = new SecureRandom();
        StringBuilder otpBuilder = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            otpBuilder.append(alphabet.charAt(secureRandom.nextInt(alphabet.length())));
        }
        String otp = otpBuilder.toString();

        context.getAuthenticationSession().setAuthNote(AUTH_NOTE_OTP_CREATED_AT, String.valueOf(System.currentTimeMillis() / 1000));
        context.getAuthenticationSession().setAuthNote(AUTH_NOTE_OTP_KEY, otp);

        if (!this.sendOtpEmail(context, knownUser, email, otp)) {
            IssuanceLimiter.release(store, emailSlot);
            IssuanceLimiter.release(store, ipSlot);
        }

        return true;
    }

    /**
     * @return true if the email was sent; on failure the error challenge is already set
     */
    private boolean sendOtpEmail(AuthenticationFlowContext context, UserModel knownUser, String email, String otp) {
        try {
            Map<String, Object> attributes = new HashMap<>();
            int ttlSeconds = ConfigHelper.getOtpLifetime(context);
            attributes.put("otp", otp);
            attributes.put("ttl", ttlSeconds);
            attributes.put("ttlMinutes", ttlSeconds / 60);
            attributes.put("realm", context.getRealm());

            UserModel recipient = knownUser != null ? knownUser : new UnverifiedEmailUser(email);

            context.getSession()
                .getProvider(EmailTemplateProvider.class)
                .setRealm(context.getRealm())
                .setUser(recipient)
                .send(
                    OTP_EMAIL_SUBJECT_KEY,
                    OTP_EMAIL_TEMPLATE_NAME,
                    attributes
                );

            logger.debugf("OTP email sent to %s", email);
            return true;
        } catch (Exception e) {
            logger.error("Failed to send OTP email", e);

            context.getEvent().user(knownUser).error(Errors.EMAIL_SEND_FAILED);
            context.failureChallenge(
                AuthenticationFlowError.INTERNAL_ERROR,
                this.buildEmailForm(context, Messages.EMAIL_SENT_ERROR, null)
            );
            return false;
        }
    }

    private boolean claimResend(AuthenticationFlowContext context, int cooldownSeconds, String otpCreatedAt) {
        if (cooldownSeconds <= 0 || otpCreatedAt == null || otpCreatedAt.isEmpty()) {
            return true;
        }

        return IssuanceLimiter.tryClaimResend(
            context.getSession().singleUseObjects(),
            context.getAuthenticationSession(),
            otpCreatedAt,
            cooldownSeconds
        );
    }

    private boolean isOtpExpired(AuthenticationFlowContext context) {
        String createdAtNote = context.getAuthenticationSession().getAuthNote(AUTH_NOTE_OTP_CREATED_AT);
        if (createdAtNote == null) {
            return true;
        }

        int lifetime = ConfigHelper.getOtpLifetime(context);
        try {
            long createdAt = Long.parseLong(createdAtNote);
            return (System.currentTimeMillis() / 1000 - lifetime) > createdAt;
        } catch (NumberFormatException e) {
            return true;
        }
    }

    private Response buildEmailForm(AuthenticationFlowContext context, String errorMessage, String field) {
        LoginFormsProvider form = context.form();
        if (errorMessage != null) {
            if (field != null) {
                form.addError(new FormMessage(field, errorMessage));
            } else {
                form.setError(errorMessage);
            }
        }
        return form.createForm(EMAIL_FORM_TEMPLATE_NAME);
    }

    private Response buildOtpForm(AuthenticationFlowContext context, String email, String errorMessage, String field) {
        LoginFormsProvider form = context.form();
        if (errorMessage != null) {
            if (field != null) {
                form.addError(new FormMessage(field, errorMessage));
            } else {
                form.setError(errorMessage);
            }
        }

        form.setAttribute("email", email);
        form.setAttribute("maskedEmail", maskEmail(email));
        return form.createForm(OTP_FORM_TEMPLATE_NAME);
    }

    private String getClientIpAddress(AuthenticationFlowContext context) {
        try {
            return context.getConnection().getRemoteAddr();
        } catch (Exception e) {
            logger.warn("Could not determine client IP address", e);
            return null;
        }
    }

    static String emailIssuanceKey(RealmModel realm, String email) {
        return "email:" + EmailOtpPasswordlessFormAuthenticator.sha256(realm.getId() + ":" + email);
    }

    static String ipIssuanceKey(RealmModel realm, String clientIp) {
        return "ip:" + EmailOtpPasswordlessFormAuthenticator.sha256(realm.getId() + ":" + clientIp);
    }

    private static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Masks an email address for safe display. See EmailOTPFormAuthenticator#maskEmail.
     */
    static String maskEmail(String email) {
        if (email == null || email.isEmpty()) {
            return email;
        }
        int atIndex = email.indexOf('@');
        if (atIndex < 0) {
            return email;
        }
        String local = email.substring(0, atIndex);
        String domain = email.substring(atIndex + 1);
        if (local.isEmpty() || domain.isEmpty()) {
            return email;
        }

        String maskedLocal = local.substring(0, Math.min(2, local.length())) + "***";

        String maskedDomain;
        int lastDotIndex = domain.lastIndexOf('.');
        if (lastDotIndex < 0) {
            maskedDomain = domain.substring(0, Math.min(2, domain.length())) + "***";
        } else {
            String preTld = domain.substring(0, lastDotIndex);
            String tld = domain.substring(lastDotIndex + 1);
            maskedDomain = preTld.substring(0, Math.min(2, preTld.length())) + "***." + tld;
        }

        return maskedLocal + "@" + maskedDomain;
    }

    /**
     * A user-shaped recipient for emailing a code to an address that has no account yet.
     * No state: the account is only created once the code is proven correct.
     */
    static final class UnverifiedEmailUser implements UserModel {
        private final String email;

        UnverifiedEmailUser(String email) {
            this.email = email;
        }

        @Override public String getId() { return "email:" + email; }
        @Override public String getUsername() { return email; }
        @Override public void setUsername(String username) {}
        @Override public Long getCreatedTimestamp() { return null; }
        @Override public void setCreatedTimestamp(Long timestamp) {}
        @Override public boolean isEnabled() { return true; }
        @Override public void setEnabled(boolean enabled) {}
        @Override public String getEmail() { return email; }
        @Override public void setEmail(String email) {}
        @Override public boolean isEmailVerified() { return false; }
        @Override public void setEmailVerified(boolean verified) {}

        @Override public void setSingleAttribute(String name, String value) {}
        @Override public void setAttribute(String name, java.util.List<String> values) {}
        @Override public void removeAttribute(String name) {}
        @Override public String getFirstAttribute(String name) { return null; }
        @Override public java.util.stream.Stream<String> getAttributeStream(String name) { return java.util.stream.Stream.empty(); }
        @Override public Map<String, java.util.List<String>> getAttributes() { return Map.of(); }
        @Override public java.util.stream.Stream<String> getRequiredActionsStream() { return java.util.stream.Stream.empty(); }
        @Override public void addRequiredAction(String action) {}
        @Override public void removeRequiredAction(String action) {}
        @Override public String getFirstName() { return null; }
        @Override public void setFirstName(String firstName) {}
        @Override public String getLastName() { return null; }
        @Override public void setLastName(String lastName) {}
        @Override public java.util.stream.Stream<org.keycloak.models.GroupModel> getGroupsStream() { return java.util.stream.Stream.empty(); }
        @Override public void joinGroup(org.keycloak.models.GroupModel group) {}
        @Override public void leaveGroup(org.keycloak.models.GroupModel group) {}
        @Override public boolean isMemberOf(org.keycloak.models.GroupModel group) { return false; }
        @Override public String getFederationLink() { return null; }
        @Override public void setFederationLink(String link) {}
        @Override public String getServiceAccountClientLink() { return null; }
        @Override public void setServiceAccountClientLink(String clientInternalId) {}

        @Override public SubjectCredentialManager credentialManager() {
            // never holds credentials; only satisfies the interface for email sending
            return new UserCredentialManager(null, null, this);
        }

        @Override public java.util.stream.Stream<org.keycloak.models.RoleModel> getRealmRoleMappingsStream() { return java.util.stream.Stream.empty(); }
        @Override public java.util.stream.Stream<org.keycloak.models.RoleModel> getClientRoleMappingsStream(org.keycloak.models.ClientModel app) { return java.util.stream.Stream.empty(); }
        @Override public boolean hasRole(org.keycloak.models.RoleModel role) { return false; }
        @Override public void grantRole(org.keycloak.models.RoleModel role) {}
        @Override public java.util.stream.Stream<org.keycloak.models.RoleModel> getRoleMappingsStream() { return java.util.stream.Stream.empty(); }
        @Override public void deleteRoleMapping(org.keycloak.models.RoleModel role) {}
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    protected String disabledByBruteForceFieldError() {
        return OTP_FORM_CODE_INPUT_NAME;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        // never called: requiresUser() is false
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // never called: requiresUser() is false
    }

    @Override
    public void close() {
    }
}
