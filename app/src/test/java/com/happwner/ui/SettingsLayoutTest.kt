package com.happwner.ui

import android.content.res.Configuration
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.view.Gravity
import androidx.core.view.allViews
import com.happwner.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SettingsLayoutTest {
	private val cards = listOf(
		R.id.itemLanguage, R.id.itemTheme, R.id.itemAnimations,
		R.id.itemXposed, R.id.itemHappanion, R.id.itemEnableBridge,
		R.id.itemWatchdog, R.id.itemProcessManualScope,
		R.id.itemProcessServerScope, R.id.itemAdvanced
	)

	private fun inflate(qualifiers: String): SettingsSectionLayout {
		RuntimeEnvironment.setQualifiers(qualifiers)
		val context = ContextThemeWrapper(RuntimeEnvironment.getApplication(), R.style.Theme_Happwner)
		val root = LayoutInflater.from(context).inflate(R.layout.fragment_settings, null)
		return root.allViews.filterIsInstance<SettingsSectionLayout>().single()
	}

	private fun layout(section: SettingsSectionLayout, widthDp: Int) {
		val width = (widthDp * section.resources.displayMetrics.density).toInt()
		section.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
			View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
		section.layout(0, 0, section.measuredWidth, section.measuredHeight)
	}

	private fun assertRow(section: SettingsSectionLayout, vararg ids: Int) {
		val row = ids.map { section.findViewById<View>(it) }
		val first = row.first()
		assertTrue("cards have room for their contents", first.width > 0 && first.height > 0)
		row.forEach { card ->
			assertEquals("aligned card top", first.top, card.top)
			assertEquals("aligned card bottom", first.bottom, card.bottom)
			assertEquals("equal card widths", first.width, card.width)
		}
		row.zipWithNext().forEach { (left, right) ->
			assertEquals("6dp card gap", section.resources.getDimensionPixelSize(R.dimen.island_margin_bottom),
				right.left - left.right)
		}
	}

	@Test
	fun `landscape sections fill the width and cards flow in two or three columns`() {
		val section = inflate("w851dp-h393dp-land-xxhdpi")
		layout(section, 851)
		assertEquals(15, section.childCount)
		assertRow(section, R.id.itemLanguage, R.id.itemTheme, R.id.itemAnimations)
		assertRow(section, R.id.itemXposed, R.id.itemHappanion)
		assertRow(section, R.id.itemEnableBridge, R.id.itemWatchdog)
		assertRow(section, R.id.itemProcessManualScope, R.id.itemProcessServerScope)
		val sectionEnds = listOf(
			R.id.itemAnimations, R.id.itemHappanion, R.id.itemWatchdog,
			R.id.itemProcessServerScope
		).map { section.findViewById<View>(it) }
		val sectionHeaders = listOf(4, 7, 10, 13).map(section::getChildAt)
		sectionEnds.zip(sectionHeaders).forEach { (above, below) ->
			assertEquals("full-width sections keep the shared section gap",
				section.resources.getDimensionPixelSize(R.dimen.spacing_large) +
					section.resources.getDimensionPixelSize(R.dimen.island_margin_bottom),
				below.top - above.bottom)
		}
		val bridge = section.findViewById<View>(R.id.itemEnableBridge)
		val watchdog = section.findViewById<View>(R.id.itemWatchdog)
		val before = bridge.height
		val watchdogBefore = watchdog.height
		section.findViewById<View>(R.id.itemLanMode).visibility = View.VISIBLE
		layout(section, 851)
		assertTrue("the row grows for the expanded bridge card", bridge.height > before)
		assertEquals("watchdog stays at its own content height while bridge is expanded",
			watchdogBefore, watchdog.height)
		val bridgeContent = (bridge as android.view.ViewGroup).getChildAt(0)
		assertEquals(Gravity.CENTER_VERTICAL,
			(bridgeContent.layoutParams as android.widget.FrameLayout.LayoutParams).gravity)
		assertTrue("expanded bridge content stays vertically centered",
			kotlin.math.abs((bridge.height - bridgeContent.height) / 2 - bridgeContent.top) <= 1)
		section.findViewById<View>(R.id.itemLanMode).visibility = View.GONE
		layout(section, 851)
		assertEquals("the row shrinks when LAN controls collapse", before, bridge.height)
	}

	private fun assertPortrait(section: SettingsSectionLayout) {
		val gap = section.resources.getDimensionPixelSize(R.dimen.island_margin_bottom)
		cards.zipWithNext().forEach { (first, second) ->
			val above = section.findViewById<View>(first)
			val below = section.findViewById<View>(second)
			assertEquals(above.left, below.left)
			assertEquals(above.width, below.width)
			assertTrue("section order is unchanged", below.top >= above.bottom + gap)
		}
	}

	@Test
	fun `portrait remains one ordered column`() {
		val section = inflate("w393dp-h851dp-port-xxhdpi")
		layout(section, 393)
		assertPortrait(section)
	}

	@Test
	fun `configuration changes rearrange the same controls without duplicates`() {
		val section = inflate("w851dp-h393dp-land-xxhdpi")
		layout(section, 851)
		val original = cards.map { section.findViewById<View>(it) }
		RuntimeEnvironment.setQualifiers("w393dp-h851dp-port-xxhdpi")
		section.dispatchConfigurationChanged(Configuration(section.resources.configuration))
		layout(section, 393)
		assertPortrait(section)
		RuntimeEnvironment.setQualifiers("w851dp-h393dp-land-xxhdpi")
		section.dispatchConfigurationChanged(Configuration(section.resources.configuration))
		layout(section, 851)
		assertEquals(original, cards.map { section.findViewById<View>(it) })
		assertEquals(15, section.childCount)
		assertRow(section, R.id.itemLanguage, R.id.itemTheme, R.id.itemAnimations)
	}
}
