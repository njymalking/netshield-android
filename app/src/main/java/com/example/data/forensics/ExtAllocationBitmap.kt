package com.example.data.forensics

/** Allocation hints only: bitmap checksums are not validated. */
internal object ExtAllocationBitmap {
    enum class State { ALLOCATED, FREE, UNKNOWN }
    fun bit(raw: ByteArray, index: Long): State {
        require(index >= 0 && index < raw.size.toLong()*8)
        return if ((raw[(index/8).toInt()].toInt() and (1 shl (index%8).toInt())) != 0)
            State.ALLOCATED else State.FREE
    }
    fun summarize(states: List<State>): State = when {
        states.any { it == State.FREE } -> State.FREE
        states.isEmpty() || states.any { it == State.UNKNOWN } -> State.UNKNOWN
        else -> State.ALLOCATED
    }
}
