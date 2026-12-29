package com.chihayasoyo.tproxy

import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.Gravity
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

class TProxyStyle(val context: Context) {
    val dark = (context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
        Configuration.UI_MODE_NIGHT_YES

    private fun tone(light: String, night: String) = Color.parseColor(if (dark) night else light)

    val canvas = tone("#F4F6FA", "#0D1017")
    val card = tone("#FFFFFF", "#161B26")
    val stroke = tone("#E6ECF5", "#242B3A")
    val inner = tone("#F0F3F9", "#1F2636")
    val accent = tone("#2B6BFF", "#4D8BFF")
    val accentSoft = tone("#EAF1FF", "#1A2B4C")
    val accentText = tone("#1E54D6", "#82B1FF")
    val primary = tone("#12161F", "#F2F5FA")
    val secondary = tone("#657085", "#98A3B8")
    val muted = tone("#949FB2", "#66728A")
    val divider = tone("#EDF1F7", "#232A39")
    val ok = tone("#12B76A", "#34D399")
    val okSoft = tone("#E8F8F0", "#122D25")
    val warn = tone("#E08600", "#FBBF24")
    val warnSoft = tone("#FFF4E5", "#2F2513")
    val error = tone("#E5484D", "#F87171")
    val errorSoft = tone("#FEECEE", "#33191D")
    val okText = tone("#087947", "#34D399")
    val warnText = tone("#9B5500", "#FBBF24")
    val errorText = tone("#B42C35", "#F87171")
    val switchOff = tone("#CED7E6", "#3A455A")
    val primaryButtonText = if (dark) Color.parseColor("#0D1017") else Color.WHITE

    enum class Tone { OK, WARN, ERROR, ACCENT, NEUTRAL }

    fun px(dp: Float) = dp * context.resources.displayMetrics.density
    fun dp(dp: Int) = (px(dp.toFloat()) + 0.5f).toInt()

    fun shape(fill: Int, radius: Int, border: Int = 0, width: Int = 1) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = px(radius.toFloat())
        if (border != 0) setStroke(dp(width), border)
    }

    fun ripple(fill: Int, radius: Int, border: Int = 0, width: Int = 1, ink: Int = accent) = RippleDrawable(
        ColorStateList.valueOf((ink and 0x00FFFFFF) or 0x25000000),
        shape(fill, radius, border, width),
        shape(Color.WHITE, radius),
    )

    fun text(label: String, size: Int, color: Int = primary, bold: Boolean = false) = TextView(context).apply {
        text = label
        textSize = size.toFloat()
        setTextColor(color)
        includeFontPadding = false
        if (bold) setTypeface(Typeface.DEFAULT, Typeface.BOLD)
    }

    fun heading(label: String, size: Int = 17) = text(label, size, bold = true).apply {
        isAccessibilityHeading = true
    }

    fun note(label: String, size: Int = 13) = text(label, size, secondary).apply {
        setLineSpacing(px(3f), 1f)
    }

    fun pill(label: String, tone: Tone) = text(label, 12, bold = true).apply {
        gravity = Gravity.CENTER
        setPadding(dp(10), dp(5), dp(10), dp(5))
        setPill(this, label, tone)
    }

    fun setPill(view: TextView, label: String, tone: Tone) {
        val (fill, ink) = when (tone) {
            Tone.OK -> okSoft to okText
            Tone.WARN -> warnSoft to warnText
            Tone.ERROR -> errorSoft to errorText
            Tone.ACCENT -> accentSoft to accentText
            Tone.NEUTRAL -> inner to secondary
        }
        view.text = label
        view.setTextColor(ink)
        view.background = shape(fill, 16)
    }

    fun button(
        label: String,
        fill: Int = inner,
        ink: Int = primary,
        outline: Int = 0,
        size: Int = 13,
        side: Int = 12,
        heightDp: Int = 44,
        click: () -> Unit,
    ) = Button(context).apply {
        text = label
        textSize = size.toFloat()
        isAllCaps = false
        includeFontPadding = false
        letterSpacing = 0f
        gravity = Gravity.CENTER
        setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL))
        setTextColor(
            ColorStateList(
                arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf()),
                intArrayOf(muted, ink),
            )
        )
        minWidth = 0
        minimumWidth = 0
        minHeight = dp(heightDp)
        minimumHeight = dp(heightDp)
        stateListAnimator = null
        backgroundTintList = null
        background = ripple(fill, 14, outline, ink = ink)
        setPadding(dp(side), dp(6), dp(side), dp(6))
        setOnClickListener { click() }
    }

    fun column(padding: Int = 0) = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        val inset = dp(padding)
        setPadding(inset, inset, inset, inset)
    }

    fun stack(parent: LinearLayout, child: View, gap: Int = 0, width: Int = LinearLayout.LayoutParams.MATCH_PARENT) {
        parent.addView(
            child,
            LinearLayout.LayoutParams(width, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(gap)
            }
        )
    }

    fun card(parent: LinearLayout, gap: Int = 12, padding: Int = 16): LinearLayout =
        column(padding).apply {
            background = shape(card, 20, stroke)
            stack(parent, this, gap)
        }
}

internal fun AppCompatActivity.showTProxyContent(root: View, ui: TProxyStyle) {
    enableEdgeToEdge()
    root.setBackgroundColor(ui.canvas)
    WindowCompat.getInsetsController(window, window.decorView).apply {
        isAppearanceLightStatusBars = !ui.dark
        isAppearanceLightNavigationBars = !ui.dark
    }
    ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
        val system = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
        val ime = insets.getInsets(WindowInsetsCompat.Type.ime()).bottom
        view.setPadding(system.left, system.top, system.right, maxOf(system.bottom, ime))
        WindowInsetsCompat.CONSUMED
    }
    setContentView(root)
    ViewCompat.requestApplyInsets(root)
}

internal class HyperSwitch(
    private val ui: TProxyStyle,
    initial: Boolean,
    label: String,
    private val onToggleRequest: (Boolean) -> Unit,
) : View(ui.context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val colors = ArgbEvaluator()
    private var checked = initial
    private var fraction = if (checked) 1f else 0f
    private var animation: ValueAnimator? = null

    init {
        minimumWidth = ui.dp(56)
        minimumHeight = ui.dp(48)
        contentDescription = label
        background = ui.ripple(Color.TRANSPARENT, 20)
        isFocusable = true
        setOnClickListener {
            if (!isEnabled) return@setOnClickListener
            onToggleRequest(!checked)
        }
    }

    fun setChecked(value: Boolean, animate: Boolean = true) {
        if (checked == value && animation == null) return
        checked = value
        animation?.cancel()
        animation = null
        if (!animate) {
            fraction = if (checked) 1f else 0f
            invalidate()
        } else {
            animation = ValueAnimator.ofFloat(fraction, if (checked) 1f else 0f).apply {
                duration = 180L
                interpolator = AccelerateDecelerateInterpolator()
                addUpdateListener {
                    fraction = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
        }
        sendAccessibilityEvent(android.view.accessibility.AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED)
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        setMeasuredDimension(
            resolveSize(minimumWidth, widthMeasureSpec),
            resolveSize(minimumHeight, heightMeasureSpec),
        )
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val halfWidth = ui.px(24f)
        val halfHeight = ui.px(14f)
        val left = width * 0.5f - halfWidth
        val cy = height * 0.5f
        paint.color = colors.evaluate(fraction, ui.switchOff, ui.accent) as Int
        paint.alpha = if (isEnabled) 255 else 110
        canvas.drawRoundRect(
            left, cy - halfHeight, left + 2 * halfWidth, cy + halfHeight,
            halfHeight, halfHeight, paint,
        )
        val travel = ui.px(20f)
        val cx = left + halfHeight + travel * (if (layoutDirection == LAYOUT_DIRECTION_RTL) 1f - fraction else fraction)
        paint.color = Color.WHITE
        paint.alpha = if (isEnabled) 255 else 155
        paint.setShadowLayer(ui.px(2f), 0f, ui.px(1f), 0x400D1936)
        canvas.drawCircle(cx, cy, ui.px(10.5f), paint)
        paint.clearShadowLayer()
    }

    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.className = android.widget.Switch::class.java.name
        info.isCheckable = true
        info.isChecked = checked
    }

    override fun onDetachedFromWindow() {
        animation?.cancel()
        animation = null
        fraction = if (checked) 1f else 0f
        super.onDetachedFromWindow()
    }
}
