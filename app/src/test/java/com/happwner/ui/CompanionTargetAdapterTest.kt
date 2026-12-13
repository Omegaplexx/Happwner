package com.happwner.ui

import android.view.ContextThemeWrapper
import android.widget.FrameLayout
import android.widget.TextView
import com.happwner.R
import com.happwner.companion.CompanionApp
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CompanionTargetAdapterTest {
	@Test
	fun `app name is the primary line and package name is secondary`() {
		val context = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_Happwner)
		val target = CompanionApp.targets.first()
		val adapter = CompanionTargetAdapter(context, CompanionApp.targets)
		val row = adapter.getView(0, null, FrameLayout(context))

		assertEquals(context.getString(target.label),
			row.findViewById<TextView>(R.id.textTargetLabel).text.toString())
		assertEquals(target.packageName,
			row.findViewById<TextView>(R.id.textTargetPackage).text.toString())
		assertEquals(context.resources.getDimensionPixelSize(R.dimen.text_size_label),
			(row.findViewById<TextView>(R.id.textTargetLabel).textSize /
				context.resources.displayMetrics.density).toInt())
	}
}
