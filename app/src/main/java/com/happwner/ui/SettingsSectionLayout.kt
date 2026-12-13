package com.happwner.ui

import android.content.Context
import android.content.res.Configuration
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import com.happwner.R
import kotlin.math.max
import kotlin.math.min

// Each XML section stays grouped for editing. In landscape its header spans the
// screen and its cards flow in a two- or three-column row grid.
class SettingsSectionLayout @JvmOverloads constructor(
	context: Context,
	attrs: AttributeSet? = null
) : ViewGroup(context, attrs) {
	private data class Section(val header: View, val cards: List<View>)
	private data class Placement(val view: View, val left: Int, val top: Int, val width: Int, val height: Int)

	private var sections: List<Section> = emptyList()
	private var placements: List<Placement> = emptyList()
	private val cardGap get() = resources.getDimensionPixelSize(R.dimen.island_margin_bottom)
	private val sectionGap get() = resources.getDimensionPixelSize(R.dimen.spacing_large)

	init {
		clipChildren = false
	}

	override fun onFinishInflate() {
		super.onFinishInflate()
		sections = (0 until childCount).map { index ->
			val section = getChildAt(index) as ViewGroup
			val children = (0 until section.childCount).map { section.getChildAt(it) }
			Section(children.first(), children.drop(1)).also { section.removeAllViews() }
		}
		removeAllViews()
		sections.forEach { section ->
			addView(section.header, copyMargins(section.header))
			section.cards.forEach { card ->
				(card as? ViewGroup)?.getChildAt(0)?.let { content ->
					(content.layoutParams as? FrameLayout.LayoutParams)?.let { params ->
						params.gravity = Gravity.CENTER_VERTICAL
						content.layoutParams = params
					}
				}
				addView(card, copyMargins(card))
			}
		}
	}

	override fun onConfigurationChanged(newConfig: Configuration) {
		super.onConfigurationChanged(newConfig)
		requestLayout()
	}

	private fun copyMargins(view: View): MarginLayoutParams {
		val old = view.layoutParams
		return if (old is MarginLayoutParams) MarginLayoutParams(old)
		else MarginLayoutParams(old ?: LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
	}

	override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
		val width = MeasureSpec.getSize(widthMeasureSpec)
		val contentWidth = max(0, width - paddingLeft - paddingRight)
		val landscape = resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
		val placementsNow = mutableListOf<Placement>()
		var y = paddingTop

		sections.forEachIndexed { sectionIndex, section ->
			if (sectionIndex > 0) y += sectionGap
			val header = section.header
			val headerMargins = header.layoutParams as MarginLayoutParams
			measureChildWithMargins(header,
				MeasureSpec.makeMeasureSpec(width, MeasureSpec.EXACTLY), 0,
				heightMeasureSpec, y + paddingBottom)
			y += headerMargins.topMargin
			placementsNow += Placement(
				header, paddingLeft + headerMargins.leftMargin, y,
				header.measuredWidth, header.measuredHeight
			)
			y += header.measuredHeight + headerMargins.bottomMargin

			val columns = if (landscape) min(section.cards.size.coerceAtLeast(1), 3) else 1
			val cellWidth = if (columns == 0) contentWidth else
				max(0, (contentWidth - cardGap * (columns - 1)) / columns)
			section.cards.chunked(columns).forEach { row ->
				var rowHeight = 0
				val bridgeExpanded = row.any { card ->
					card.id == R.id.itemEnableBridge &&
						(card.findViewById<View>(R.id.textBridgeAddress)?.visibility == View.VISIBLE ||
							card.findViewById<View>(R.id.itemLanMode)?.visibility == View.VISIBLE)
				}
				val rowViews = row.mapIndexed { column, card ->
					val margins = card.layoutParams as MarginLayoutParams
					val cardWidth = max(0, cellWidth - margins.leftMargin - margins.rightMargin)
					val childWidth = MeasureSpec.makeMeasureSpec(cardWidth, MeasureSpec.EXACTLY)
					val childHeight = getChildMeasureSpec(
						heightMeasureSpec,
						paddingTop + paddingBottom + margins.topMargin + margins.bottomMargin,
						margins.height
					)
					card.measure(childWidth, childHeight)
					rowHeight = max(rowHeight, margins.topMargin + card.measuredHeight + margins.bottomMargin)
					Placement(card,
						paddingLeft + column * (cellWidth + cardGap) + margins.leftMargin,
						y + margins.topMargin, card.measuredWidth, 0)
				}
				val finalRowViews = rowViews.map { placement ->
					val card = placement.view
					val margins = card.layoutParams as MarginLayoutParams
					val leaveAtContentHeight = bridgeExpanded && card.id == R.id.itemWatchdog
					val cardHeight = if (leaveAtContentHeight) card.measuredHeight else
						max(0, rowHeight - margins.topMargin - margins.bottomMargin)
					if (!leaveAtContentHeight) {
						card.measure(
							MeasureSpec.makeMeasureSpec(card.measuredWidth, MeasureSpec.EXACTLY),
							MeasureSpec.makeMeasureSpec(cardHeight, MeasureSpec.EXACTLY)
						)
					}
					placement.copy(width = card.measuredWidth, height = cardHeight)
				}
				placementsNow += finalRowViews
				y += rowHeight
			}
		}

		y += paddingBottom
		placements = placementsNow
		setMeasuredDimension(
			resolveSize(max(suggestedMinimumWidth, width), widthMeasureSpec),
			resolveSize(max(suggestedMinimumHeight, y), heightMeasureSpec)
		)
	}

	override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
		placements.forEach { (view, x, y, width, height) ->
			view.layout(x, y, x + width, y + height)
		}
	}

	override fun generateDefaultLayoutParams() =
		MarginLayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT)

	override fun generateLayoutParams(attrs: AttributeSet) = MarginLayoutParams(context, attrs)

	override fun generateLayoutParams(params: LayoutParams) = MarginLayoutParams(params)

	override fun checkLayoutParams(params: LayoutParams) = params is MarginLayoutParams
}
