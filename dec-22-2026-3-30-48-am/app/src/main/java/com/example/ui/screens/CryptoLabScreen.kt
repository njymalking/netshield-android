package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.MenuBook
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.crypto.SecurityGuideItem
import com.example.data.crypto.SecurityGuidesData
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.state.CryptoUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import java.util.Locale

private enum class LabTab(val labelAr: String) {
    PASSWORD("كلمات المرور"),
    HASH("التجزئة Hash"),
    GUIDE("الدليل الأمني")
}

@Composable
fun CryptoLabScreen(
    state: CryptoUiState,
    onPasswordChange: (String) -> Unit,
    onOptionsChange: (Int, Boolean, Boolean, Boolean) -> Unit,
    onGeneratePassword: () -> Unit,
    onHashInputChange: (String) -> Unit,
    onSelectHashAlgo: (String) -> Unit,
    onExpectedHashChange: (String) -> Unit,
    onToggleGuide: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var selectedTab by rememberSaveable { mutableStateOf(LabTab.PASSWORD) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text(
                text = stringResource(R.string.crypto_title),
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
        }

        item {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                LabTab.entries.forEach { tab ->
                    val icon = when (tab) {
                        LabTab.PASSWORD -> Icons.Rounded.Key
                        LabTab.HASH -> Icons.Rounded.Fingerprint
                        LabTab.GUIDE -> Icons.Rounded.MenuBook
                    }
                    FilterChip(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        label = { Text(tab.labelAr) },
                        leadingIcon = {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        },
                        modifier = Modifier.testTag("lab_tab_${tab.name.lowercase()}")
                    )
                }
            }
        }

        when (selectedTab) {
            LabTab.PASSWORD -> {
                item {
                    PasswordLabCard(
                        state = state,
                        onPasswordChange = onPasswordChange,
                        onOptionsChange = onOptionsChange,
                        onGeneratePassword = onGeneratePassword,
                        onCopy = { copyToClipboard(context, "كلمة مرور", it) }
                    )
                }
            }

            LabTab.HASH -> {
                item {
                    HashLabCard(
                        state = state,
                        onHashInputChange = onHashInputChange,
                        onSelectAlgo = onSelectHashAlgo,
                        onExpectedHashChange = onExpectedHashChange,
                        onCopy = { copyToClipboard(context, "Hash", it) }
                    )
                }
            }

            LabTab.GUIDE -> {
                item {
                    val total = SecurityGuidesData.guides.size
                    val done = state.completedGuideIds.count { id ->
                        SecurityGuidesData.guides.any { it.id == id }
                    }
                    val progress = if (total > 0) done.toFloat() / total else 0f
                    Card(
                        shape = RoundedCornerShape(20.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "تقدّم خطة الحماية الشخصية",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                SeverityPill(
                                    text = "$done / $total",
                                    severity = if (done == total) CheckSeverity.PASS else CheckSeverity.INFO
                                )
                            }
                            LinearProgressIndicator(
                                progress = { progress },
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text(
                                text = "طبّق البنود التالية لتأمين جهازك وشبكتك وحساباتك ضد أبرز التهديدات السيبرانية.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                items(SecurityGuidesData.guides, key = { it.id }) { guide ->
                    GuideChecklistCard(
                        item = guide,
                        isCompleted = state.completedGuideIds.contains(guide.id),
                        onToggle = { onToggleGuide(guide.id) }
                    )
                }
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun PasswordLabCard(
    state: CryptoUiState,
    onPasswordChange: (String) -> Unit,
    onOptionsChange: (Int, Boolean, Boolean, Boolean) -> Unit,
    onGeneratePassword: () -> Unit,
    onCopy: (String) -> Unit
) {
    val analysis = state.passwordAnalysis
    val scoreColor = when {
        analysis.score >= 80 -> CyberEmerald
        analysis.score >= 55 -> CyberAmber
        analysis.score > 0 -> CyberCrimson
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = state.passwordInput,
                    onValueChange = onPasswordChange,
                    label = { Text(stringResource(R.string.crypto_password_label)) },
                    singleLine = true,
                    trailingIcon = {
                        if (state.passwordInput.isNotEmpty()) {
                            IconButton(
                                onClick = { onCopy(state.passwordInput) },
                                modifier = Modifier.testTag("copy_password_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.crypto_copy)
                                )
                            }
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("password_lab_input")
                )
            }

            // Strength meter
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = analysis.strengthLabel,
                        style = MaterialTheme.typography.titleSmall,
                        color = scoreColor
                    )
                    Text(
                        text = "${String.format(Locale.US, "%.1f", analysis.entropyBits)} bit",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                LinearProgressIndicator(
                    progress = { analysis.score / 100f },
                    color = scoreColor,
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = "الزمن التقديري للكسر (GPU): ${analysis.crackTimeEstimate}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // Criteria chips
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                CriterionRow("أحرف صغيرة (a-z)", analysis.hasLowercase)
                CriterionRow("أحرف كبيرة (A-Z)", analysis.hasUppercase)
                CriterionRow("أرقام (0-9)", analysis.hasDigits)
                CriterionRow("رموز خاصة (!@#\$)", analysis.hasSymbols)
                CriterionRow("طول 12 حرفاً فأكثر", analysis.length >= 12)
                if (analysis.hasRepeatedChars) {
                    CriterionRow("تم رصد أحرف متكررة متتالية", false)
                }
                if (analysis.isCommonPattern) {
                    CriterionRow("تحتوي على نمط شائع أو متسلسل", false)
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            // Generator controls
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("طول كلمة المرور المولّدة", style = MaterialTheme.typography.titleSmall)
                Text(
                    text = "${state.generatedLength}",
                    style = MaterialTheme.typography.titleSmall,
                    color = CyberCyan
                )
            }
            Slider(
                value = state.generatedLength.toFloat(),
                onValueChange = {
                    onOptionsChange(it.toInt(), state.includeUpper, state.includeDigits, state.includeSymbols)
                },
                valueRange = 10f..36f,
                steps = 25
            )

            ToggleRow("تضمين أحرف كبيرة", state.includeUpper) {
                onOptionsChange(state.generatedLength, it, state.includeDigits, state.includeSymbols)
            }
            ToggleRow("تضمين أرقام", state.includeDigits) {
                onOptionsChange(state.generatedLength, state.includeUpper, it, state.includeSymbols)
            }
            ToggleRow("تضمين رموز خاصة", state.includeSymbols) {
                onOptionsChange(state.generatedLength, state.includeUpper, state.includeDigits, it)
            }

            Button(
                onClick = onGeneratePassword,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
                    .testTag("generate_password_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.crypto_generate_password))
            }
        }
    }
}

@Composable
private fun HashLabCard(
    state: CryptoUiState,
    onHashInputChange: (String) -> Unit,
    onSelectAlgo: (String) -> Unit,
    onExpectedHashChange: (String) -> Unit,
    onCopy: (String) -> Unit
) {
    val algorithms = listOf("SHA-256", "SHA-512", "SHA-1", "MD5")
    val matchState = when {
        state.expectedHash.isBlank() || state.computedHash.isBlank() -> null
        state.expectedHash.trim().equals(state.computedHash.trim(), ignoreCase = true) -> true
        else -> false
    }

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                algorithms.forEach { algo ->
                    FilterChip(
                        selected = state.hashAlgorithm == algo,
                        onClick = { onSelectAlgo(algo) },
                        label = { MonoValueText(text = algo) },
                        modifier = Modifier.testTag("hash_algo_${algo.lowercase().replace("-", "_")}")
                    )
                }
            }

            if (state.hashAlgorithm == "MD5" || state.hashAlgorithm == "SHA-1") {
                Surface(
                    color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.7f),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "تنبيه: ${state.hashAlgorithm} غير آمنة للتواقيع الأمنية أو كلمات المرور؛ استخدم SHA-256 أو SHA-512.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            OutlinedTextField(
                value = state.hashInput,
                onValueChange = onHashInputChange,
                label = { Text(stringResource(R.string.crypto_hash_input_label)) },
                minLines = 2,
                maxLines = 4,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("hash_text_input")
            )

            if (state.computedHash.isNotEmpty()) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.3f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "الناتج (${state.hashAlgorithm})",
                                style = MaterialTheme.typography.labelLarge,
                                color = CyberCyan
                            )
                            IconButton(
                                onClick = { onCopy(state.computedHash) },
                                modifier = Modifier.testTag("copy_hash_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.crypto_copy),
                                    tint = CyberCyan
                                )
                            }
                        }
                        MonoValueText(
                            text = state.computedHash,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 5
                        )
                    }
                }
            }

            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = state.expectedHash,
                    onValueChange = onExpectedHashChange,
                    label = { Text(stringResource(R.string.crypto_hash_verify_label)) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("expected_hash_input")
                )
            }

            if (matchState != null) {
                Surface(
                    color = if (matchState) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(12.dp)
                    ) {
                        Icon(
                            imageVector = if (matchState) Icons.Rounded.Verified else Icons.Rounded.Close,
                            contentDescription = null,
                            tint = if (matchState) CyberEmerald else CyberCrimson
                        )
                        Text(
                            text = if (matchState) "تطابق تام — سلامة البيانات مؤكدة." else "عدم تطابق — قد تكون البيانات معدّلة.",
                            style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Bold),
                            color = if (matchState) CyberEmerald else CyberCrimson
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun GuideChecklistCard(
    item: SecurityGuideItem,
    isCompleted: Boolean,
    onToggle: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (isCompleted) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f)
            } else {
                MaterialTheme.colorScheme.surfaceContainer
            }
        ),
        border = BorderStroke(
            1.dp,
            if (isCompleted) CyberEmerald.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outlineVariant
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onToggle)
            .testTag("guide_card_${item.id}")
    ) {
        Row(
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(12.dp)
        ) {
            Checkbox(
                checked = isCompleted,
                onCheckedChange = { onToggle() }
            )
            Column(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier
                    .weight(1f)
                    .padding(top = 6.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = item.category,
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberCyan
                    )
                    SeverityPill(
                        text = item.priority,
                        severity = if (item.priority == "أولوية قصوى") CheckSeverity.WARN else CheckSeverity.INFO
                    )
                }
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = item.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun CriterionRow(label: String, passed: Boolean) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Icon(
            imageVector = if (passed) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
            contentDescription = null,
            tint = if (passed) CyberEmerald else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(16.dp)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = if (passed) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun ToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, context.getString(R.string.crypto_copied), Toast.LENGTH_SHORT).show()
}
