package com.example.sentinel_flutter_app

import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity

class MainActivity : FlutterFragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enforceScreenProtection()
    }

    override fun onResume() {
        super.onResume()
        enforceScreenProtection()
    }

    private fun enforceScreenProtection() {
        // Prevent screenshots, screen recording, and recent-apps thumbnail capture
        // across all Sentinel screens displaying keys or authorization prompts.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }
}
