package com.example.data.local

import android.content.Context
import androidx.core.content.edit

class ChecklistPreferences(context: Context) {
    private val prefs = context.getSharedPreferences("netshield_checklist", Context.MODE_PRIVATE)

    fun loadCompletedIds(): Set<String> {
        return prefs.getStringSet(KEY_COMPLETED, emptySet())?.toSet() ?: emptySet()
    }

    fun setCompleted(itemId: String, completed: Boolean) {
        val updated = loadCompletedIds().toMutableSet()
        if (completed) updated.add(itemId) else updated.remove(itemId)
        prefs.edit { putStringSet(KEY_COMPLETED, updated) }
    }

    private companion object {
        const val KEY_COMPLETED = "completed_guide_ids"
    }
}
