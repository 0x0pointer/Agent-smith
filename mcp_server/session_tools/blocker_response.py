"""Pending-steering surfacing for session() replies (which bypass the envelope).

The blocked-completion text itself is ``completion_render``'s; this keeps ``_pending_steer_block``
as the thin, marking wrapper ``status`` uses over the same steer helpers."""


def _pending_steer_block() -> str:
    """Return a formatted block of pending steering directives, or ''.

    session() responses bypass the envelope wrapper, which is where
    steering directives are normally injected. When Smith is stuck in a
    complete()→HIR→resume loop, it never makes an envelope-wrapped tool
    call, so HUMAN_STEER messages from the dashboard pile up in
    steering_queue.json with status='pending' and are never seen.
    This helper surfaces them inline so the blocked path delivers them
    too. mark_injected is called so the envelope's nag mode picks up
    from here on the next non-session tool call. The wording lives in
    completion_render.steer_block.
    """
    try:
        from core.steering import steering_queue
        from .completion_render import blocked_steer_order, steer_block, steering_tuples
        steering = blocked_steer_order(steering_tuples(steering_queue.get_active()))
        if not steering:
            return ""
        for sid, *_rest in steering:
            steering_queue.mark_injected(sid)
        return steer_block(steering)
    except Exception:
        # Steering failures must never break tool dispatch.
        return ""
