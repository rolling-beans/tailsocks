package io.github.bropines.tailscaled.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootDaemonWakeScriptTest {

    @Test
    fun wakeScriptReadsProcCmdlineWithoutToyboxTrOrPipeline() {
        val script = RootDaemon.wakeRootDaemonScript(
            "/data/user/0/io.github.bropines.tailscaled/files/tailscaled.sock"
        )

        val processArg = '$' + "p"
        assertTrue(script.contains("grep -az -- '^--statedir=' /proc/" + processArg + "/cmdline >/dev/null 2>&1 || continue"))
        assertTrue(script.contains("grep -azFx -- '--socket=/data/user/0/io.github.bropines.tailscaled/files/tailscaled.sock' /proc/" + processArg + "/cmdline >/dev/null 2>&1 || continue"))
        assertTrue(script.contains("kill -USR1 " + processArg))
        assertFalse(script.contains("tr "))
        assertFalse(script.contains("grep -q"))
        assertFalse(script.contains(" | "))
    }

    @Test
    fun soMarkScriptChecksDaemonWithoutToyboxTrOrPipeline() {
        val script = SoMarkGate.daemonMarksByEnvironScript("/data/app/example/lib/arm64")
        val proc = '$' + "p"
        assertTrue(script.contains("grep -az -- '^--statedir=' /proc/" + proc + "/cmdline >/dev/null 2>&1 || continue"))
        assertTrue(script.contains("readlink /proc/" + proc + "/exe"))
        assertTrue(script.contains("'/data/app/example/lib/arm64'*) echo SOMARK_ENV_OURS; break;;"))
        assertFalse(script.contains("tr "))
        assertFalse(script.contains("grep -q"))
        assertFalse(script.contains(" | "))
    }
}
