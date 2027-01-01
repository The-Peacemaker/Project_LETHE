package com.projectlethe.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBg
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheSurface
import com.projectlethe.app.ui.theme.LetheSurfaceHigh
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText
import com.projectlethe.app.ui.theme.LetheViolet

@Composable
fun LetheCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    contentPadding: PaddingValues = PaddingValues(18.dp),
    containerColor: Color = LetheSurface,
    borderColor: Color = LetheOutline.copy(alpha = 0.65f),
    content: @Composable ColumnScope.() -> Unit
) {
    Card(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        border = BorderStroke(1.dp, borderColor),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Column(modifier = Modifier.padding(contentPadding), content = content)
    }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = LetheTeal,
        modifier = modifier
    )
}

@Composable
fun StatusChip(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null
) {
    Surface(
        modifier = modifier,
        color = color.copy(alpha = 0.13f),
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.38f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (icon != null) Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(13.dp))
            Text(
                text = text,
                color = color,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1
            )
        }
    }
}

@Composable
fun InfoRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    mono: Boolean = false,
    valueColor: Color = LetheText,
    labelWidth: Dp = 108.dp
) {
    Row(modifier = modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = LetheMuted,
            modifier = Modifier.width(labelWidth)
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = value,
            style = if (mono) {
                MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 18.sp)
            } else {
                MaterialTheme.typography.bodyMedium
            },
            color = valueColor,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
fun RingMark(
    modifier: Modifier = Modifier,
    size: Dp = 132.dp,
    accent: Color = LetheTeal,
    secondary: Color = LetheBlue,
    bead: Color = LetheAmber
) {
    Canvas(modifier = modifier.size(size)) {
        val stroke = this.size.minDimension * 0.075f
        val r = this.size.minDimension / 2f - stroke * 0.7f
        val c = Offset(this.size.width / 2f, this.size.height / 2f)
        // Soft outer glow
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(accent.copy(alpha = 0.18f), Color.Transparent),
                center = c,
                radius = this.size.minDimension * 0.55f
            ),
            radius = this.size.minDimension * 0.55f,
            center = c
        )
        // Main gradient ring
        drawCircle(
            brush = Brush.linearGradient(
                colors = listOf(accent, secondary, LetheViolet, accent),
                start = Offset(c.x - r, c.y - r),
                end = Offset(c.x + r, c.y + r)
            ),
            radius = r,
            center = c,
            style = Stroke(width = stroke)
        )
        // Inner shadow ring
        drawCircle(color = LetheBg.copy(alpha = 0.96f), radius = r * 0.64f, center = c)
        drawCircle(
            color = accent.copy(alpha = 0.28f),
            radius = r * 0.64f,
            center = c,
            style = Stroke(width = this.size.minDimension * 0.008f)
        )
        // A single "bead" on the ring; the ring is an identity, not a vault.
        drawCircle(color = bead, radius = stroke * 0.36f, center = Offset(c.x + r * 0.72f, c.y - r * 0.70f))
        drawCircle(color = LetheBg, radius = stroke * 0.16f, center = Offset(c.x + r * 0.72f, c.y - r * 0.70f))
        // Small tick marks at cardinal points
        for (i in 0 until 12) {
            if (i % 3 == 0) continue
            val angle = Math.toRadians((i * 30.0) - 90.0)
            val inner = r * 0.74f
            val outer = r * 0.80f
            drawLine(
                color = accent.copy(alpha = 0.35f),
                start = Offset(c.x + (inner * Math.cos(angle)).toFloat(), c.y + (inner * Math.sin(angle)).toFloat()),
                end = Offset(c.x + (outer * Math.cos(angle)).toFloat(), c.y + (outer * Math.sin(angle)).toFloat()),
                strokeWidth = this.size.minDimension * 0.008f
            )
        }
    }
}

@Composable
fun ChoiceChip(
    text: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Surface(
        modifier = modifier.clip(RoundedCornerShape(12.dp)).clickable { onClick() },
        color = if (selected) LetheTeal.copy(alpha = 0.16f) else LetheSurfaceHigh.copy(alpha = 0.6f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, if (selected) LetheTeal.copy(alpha = 0.7f) else LetheOutline.copy(alpha = 0.65f))
    ) {
        Text(
            text = text,
            color = if (selected) LetheTeal else LetheText,
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
            maxLines = 1
        )
    }
}

@Composable
fun MonoBlock(
    text: String,
    modifier: Modifier = Modifier,
    maxHeight: Dp? = null,
    textColor: Color = LetheText
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = LetheBg.copy(alpha = 0.72f),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, LetheOutline.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    lineHeight = 17.sp
                ),
                color = textColor
            )
        }
    }
}

@Composable
fun KeyValueLine(
    icon: ImageVector?,
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
    tint: Color = LetheTeal,
    trailing: String? = null
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (icon != null) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .background(tint.copy(alpha = 0.12f), RoundedCornerShape(11.dp)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(19.dp))
            }
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = LetheText, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (!subtitle.isNullOrBlank()) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = LetheMuted, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
        }
        if (trailing != null) {
            Text(trailing, style = MaterialTheme.typography.labelMedium, color = tint)
        }
    }
}

@Composable
fun GradientRule(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(
                Brush.horizontalGradient(
                    listOf(LetheTeal.copy(alpha = 0.55f), LetheBlue.copy(alpha = 0.2f), Color.Transparent)
                )
            )
    )
}
