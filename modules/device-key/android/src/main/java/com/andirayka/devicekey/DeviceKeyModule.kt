package com.andirayka.devicekey

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import expo.modules.kotlin.Promise
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.functions.Queues
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

private const val KEYSTORE = "AndroidKeyStore"
private const val ALIAS = "wallet-login"

class KeyInvalidatedException :
  CodedException("ERR_KEY_INVALIDATED", "A biometric was enrolled after this key was made", null)

class NoKeyException : CodedException("ERR_NO_KEY", "There is no login key", null)

class DeviceKeyModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("DeviceKey")

    Function("biometricStatus") {
      val context = appContext.reactContext ?: throw Exceptions.ReactContextLost()
      when (BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG)) {
        BiometricManager.BIOMETRIC_SUCCESS -> "ready"
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "none_enrolled"
        else -> "unavailable"
      }
    }

    Function("keyStatus") {
      if (!keyStore().containsAlias(ALIAS)) return@Function "none"
      try {
        newSignature()
        "ready"
      } catch (e: KeyInvalidatedException) {
        "invalidated"
      }
    }

    AsyncFunction("createKey") { createKey() }

    // The naive check: the answer is only "yes". Nothing is unlocked by it.
    AsyncFunction("confirmBiometric") { title: String, promise: Promise ->
      showPrompt(title, null, promise) { promise.resolve(true) }
    }.runOnQueue(Queues.MAIN)

    // The bound check: the fingerprint authorises this one Signature object, once.
    AsyncFunction("signChallenge") { challenge: String, title: String, promise: Promise ->
      val bytes = Base64.decode(challenge, Base64.NO_WRAP)
      showPrompt(title, BiometricPrompt.CryptoObject(newSignature()), promise) { result ->
        try {
          val signature = result.cryptoObject!!.signature!!
          signature.update(bytes)
          promise.resolve(base64(signature.sign()))
        } catch (e: Exception) {
          promise.reject("ERR_SIGN", e.message, e)
        }
      }
    }.runOnQueue(Queues.MAIN)

    AsyncFunction("setScreenSecure") { secure: Boolean ->
      val window = activity().window
      if (secure && !BuildConfig.ALLOW_SCREENSHOTS) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
      } else {
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
      }
    }.runOnQueue(Queues.MAIN)
  }

  private fun activity() =
    appContext.currentActivity as? FragmentActivity ?: throw Exceptions.MissingActivity()

  private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

  private fun base64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

  /** Replaces any earlier key. The private key never leaves Keystore. */
  private fun createKey(): Map<String, Any> {
    val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setUserAuthenticationRequired(true)
      // 0 seconds: every single use needs its own strong biometric. The screen lock PIN does not count.
      .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      .setInvalidatedByBiometricEnrollment(true)
      .build()
    val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
      .apply { initialize(spec) }
      .generateKeyPair()
    val info = KeyFactory.getInstance(pair.private.algorithm, KEYSTORE)
      .getKeySpec(pair.private, KeyInfo::class.java)
    return mapOf(
      "publicKey" to base64(pair.public.encoded),
      // What Keystore reports about the key. Do not take invalidatedByEnrollment as proof: on the API 36
      // emulator it was true even for a key built with false.
      "keyInfo" to mapOf(
        "securityLevel" to when (info.securityLevel) {
          KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
          KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted_environment"
          KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
          KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "unknown_secure"
          else -> "unknown"
        },
        "authRequired" to info.isUserAuthenticationRequired,
        "authValiditySeconds" to info.userAuthenticationValidityDurationSeconds,
        "authEnforcedBySecureHardware" to info.isUserAuthenticationRequirementEnforcedBySecureHardware,
        "invalidatedByEnrollment" to info.isInvalidatedByBiometricEnrollment,
      ),
    )
  }

  /** Android refuses here, before any prompt, when a new biometric has made the key useless. */
  private fun newSignature(): Signature {
    val key = keyStore().getKey(ALIAS, null) as? PrivateKey ?: throw NoKeyException()
    return try {
      Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw KeyInvalidatedException()
    }
  }

  private fun showPrompt(
    title: String,
    crypto: BiometricPrompt.CryptoObject?,
    promise: Promise,
    onSuccess: (BiometricPrompt.AuthenticationResult) -> Unit,
  ) {
    val activity = activity()
    val callback = object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onSuccess(result)

      // A wrong finger is not an error: the prompt stays open and nothing happens here.
      override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
        val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
          errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
          errorCode == BiometricPrompt.ERROR_CANCELED
        promise.reject(if (cancelled) "ERR_CANCELLED" else "ERR_BIOMETRIC", errString.toString(), null)
      }
    }
    val info = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setAllowedAuthenticators(BIOMETRIC_STRONG)
      .setNegativeButtonText("Cancel")
      .build()
    val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
    if (crypto == null) prompt.authenticate(info) else prompt.authenticate(info, crypto)
  }
}
