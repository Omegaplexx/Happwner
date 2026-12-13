package com.happwner.ui

import android.content.Context
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.TextView
import com.happwner.R
import com.happwner.companion.CompanionTarget

// The package names Happanion can take, each with the name of its usual app on a line below. The
// label is found by package name, not position, as the list is the adapter's to filter.
class CompanionTargetAdapter(
	context: Context,
	private val targets: List<CompanionTarget>
) : ArrayAdapter<String>(context, R.layout.item_companion_target, targets.map { it.packageName }) {

	override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
		val row = convertView ?: LayoutInflater.from(context).inflate(R.layout.item_companion_target, parent, false)
		val packageName = getItem(position).orEmpty()
		row.findViewById<TextView>(R.id.textTargetPackage).text = packageName
		row.findViewById<TextView>(R.id.textTargetLabel).setText(targets.first { it.packageName == packageName }.label)
		return row
	}

	override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup): View =
		getView(position, convertView, parent)
}
