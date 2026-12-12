package com.example.data

import com.example.security.vault.SecureVault

object FirebaseConfig {
    val RTDB_URL: String get() = SecureVault.firebaseRtdbUrl
    val DEFAULT_TELEGRAM_HANDLE: String get() = SecureVault.defaultTelegramHandle
    val DEFAULT_TELEGRAM_URL: String get() = SecureVault.defaultTelegramUrl
    val DEFAULT_OFF_NOTICE: String get() = SecureVault.defaultOffNotice
}

