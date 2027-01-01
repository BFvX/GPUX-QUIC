package com.v2ray.ang.ui.mobile.server

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.v2ray.ang.R
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.ui.mobile.server.ProfileEditorResult.finishSaved
import com.v2ray.ang.vm.ServerViewModel

class ServerGpuxActivity : BaseServerActivity() {
    override val serverConfigType = EConfigType.GPUX

    @Composable
    override fun ScreenContent() {
        val state = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.fromProfileItem(initialConfig)
        }
        val tcpKey = rememberTextFieldState(initialText = state.password)
        val udpKey = rememberTextFieldState(initialText = state.gpuxUdpKey)
        LaunchedEffect(viewModel) {
            viewModel.viewModelEvent.collect { event ->
                if (event is ServerViewModel.ProfileSaved) finishSaved(event.guid, isRunning)
            }
        }
        ServerEditorScaffold(
            title = stringResource(R.string.gpux_title),
            onSaveClick = {
                state.password = tcpKey.text.toString().trim()
                state.gpuxUdpKey = udpKey.text.toString().trim()
                if (validateBasicConfig(state)) {
                    viewModel.saveOutbound(editGuid, subscriptionId, state.toProfileItem(initialConfig))
                }
            }
        ) {
            CommonBasicFields(state)
            FormTextField(stringResource(R.string.server_lab_sni), state.sni, { state.sni = it.trim() })
            CredentialField(stringResource(R.string.gpux_tcp_key), tcpKey)
            FormTextField(
                label = stringResource(R.string.gpux_udp_port),
                value = state.gpuxUdpPort,
                onValueChange = { state.gpuxUdpPort = it.trim() },
                keyboardType = KeyboardType.Number
            )
            CredentialField(stringResource(R.string.gpux_udp_key), udpKey)
        }
    }

    @Composable
    private fun CredentialField(label: String, state: TextFieldState) {
        OutlinedSecureTextField(
            state = state,
            label = { Text(label) },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
            textObfuscationMode = TextObfuscationMode.Hidden
        )
    }
}
