package ch.jacem.for_keycloak.email_otp_authenticator;

import java.util.Arrays;
import java.util.List;

import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.provider.ProviderConfigProperty;


public class EmailOtpPasswordlessFormAuthenticatorFactory implements AuthenticatorFactory {
    public final static String PROVIDER_ID = "email-otp-passwordless-form";
    private final static EmailOtpPasswordlessFormAuthenticator SINGLETON = new EmailOtpPasswordlessFormAuthenticator();

    public static final String SETTINGS_KEY_REQUIRE_PROFILE_UPDATE = "require-profile-update";
    public static final boolean SETTINGS_DEFAULT_VALUE_REQUIRE_PROFILE_UPDATE = true;

    public static final String SETTINGS_KEY_IP_ISSUANCE_LIMIT = "ip-issuance-limit";
    public static final int SETTINGS_DEFAULT_VALUE_IP_ISSUANCE_LIMIT = 10;

    public static final String SETTINGS_KEY_IP_ISSUANCE_WINDOW = "ip-issuance-window";
    public static final int SETTINGS_DEFAULT_VALUE_IP_ISSUANCE_WINDOW = 900;    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public void init(Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getReferenceCategory() {
        // Must be one of the categories Keycloak's DefaultBruteForceProtector
        // accepts (ALLOWED_AUTHENTICATION_CATEGORIES); otherwise failed OTP
        // submissions are never counted and brute-force protection stays
        // disengaged.
        return OTPCredentialModel.TYPE;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public boolean isUserSetupAllowed() {
        // UPDATE_PROFILE is triggered by the authenticator itself on auto-creation
        return true;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public String getDisplayType() {
        return "Email OTP Passwordless Form";
    }

    @Override
    public String getHelpText() {
        return "Passwordless login: the user enters an email address, receives a code, and the account is created only after a correct code. Pair with the identity provider redirector when social login should be offered too.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Arrays.asList(
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_CODE_ALPHABET,
                "Code Alphabet",
                "The alphabet used to generate the code.",
                ProviderConfigProperty.STRING_TYPE,
                EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_CODE_ALPHABET
            ),
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_CODE_LENGTH,
                "Code Length",
                "The length of the generated code.",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_CODE_LENGTH)
            ),
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_CODE_LIFETIME,
                "Code Lifetime",
                "The number of seconds the code would remain valid (Default: 600s = 10min).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_CODE_LIFETIME)
            ),
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_RESEND_COOLDOWN,
                "Resend Cooldown (seconds)",
                "Minimum number of seconds between the current code being sent and a resend being allowed. Resends within the cooldown are refused and the current code stays valid. Set to 0 to disable (Default: 0).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_RESEND_COOLDOWN)
            ),
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_ISSUANCE_LIMIT,
                "Max Codes per Email",
                "Maximum number of codes emailed to one address within the issuance window, counted across all login attempts, including ones started by someone else. Once reached, no further codes are sent until the window allows it. At most 100. Set to 0 to disable (Default: 0).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_ISSUANCE_LIMIT)
            ),
            new ProviderConfigProperty(
                EmailOTPFormAuthenticatorFactory.SETTINGS_KEY_ISSUANCE_LIMIT_WINDOW,
                "Issuance Window (seconds)",
                "The sliding window, in seconds, over which 'Max Codes per Email' is counted (Default: 900s = 15min).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(EmailOTPFormAuthenticatorFactory.SETTINGS_DEFAULT_VALUE_ISSUANCE_LIMIT_WINDOW)
            ),
            new ProviderConfigProperty(
                SETTINGS_KEY_IP_ISSUANCE_LIMIT,
                "Max Codes per IP",
                "Maximum number of codes emailed to one client IP address within the per-IP window, across all email addresses. This bounds code-flooding of a mail domain from one source. Set to 0 to disable (Default: 10).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(SETTINGS_DEFAULT_VALUE_IP_ISSUANCE_LIMIT)
            ),
            new ProviderConfigProperty(
                SETTINGS_KEY_IP_ISSUANCE_WINDOW,
                "Per-IP Window (seconds)",
                "The sliding window, in seconds, over which 'Max Codes per IP' is counted (Default: 900s = 15min).",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(SETTINGS_DEFAULT_VALUE_IP_ISSUANCE_WINDOW)
            ),
            new ProviderConfigProperty(
                SETTINGS_KEY_REQUIRE_PROFILE_UPDATE,
                "Require Profile Update",
                "If enabled, users created on their first successful code get the Update Profile required action, so Keycloak asks for their name before the first login completes.",
                ProviderConfigProperty.BOOLEAN_TYPE,
                String.valueOf(SETTINGS_DEFAULT_VALUE_REQUIRE_PROFILE_UPDATE)
            )
        );
    }
}
