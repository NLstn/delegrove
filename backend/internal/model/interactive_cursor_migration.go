package model

import "gorm.io/gorm"

// bindLegacyInteractiveCursors only binds a formerly session-wide cursor
// when all retained scope-bearing evidence identifies ONE exact execution,
// fence, owner and team. It never rewrites an existing binding, moves
// sequence/floor values, guesses from the current lease or grant alone, or decrypts a
// retained event. Ambiguous/unprovable legacy journals stay unavailable
// to live/replay operations. Called by the managed PostgreSQL migration
// owner under its schema transaction, not by runtime control.
func bindLegacyInteractiveCursors(tx *gorm.DB) error {
	return tx.Exec(`
    WITH journal_evidence AS MATERIALIZED (
        SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_events
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_commands
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_permissions
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_native_sessions
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_finishes
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_finish_proofs
    ), evidence AS MATERIALIZED (
        SELECT * FROM journal_evidence
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_runtime_grants
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_native_checkpoints
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_suspend_intents
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_workspace_checkpoints
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_suspend_stop_proofs
        UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_workspace_checkpoint_proofs
    ), unique_scope AS (
        SELECT c.session_id, min(e.execution_id::text)::uuid AS execution_id, min(e.fence) AS fence
        FROM interactive_cursors c JOIN evidence e USING (session_id)
        WHERE c.execution_id IS NULL AND c.fence=0
          AND EXISTS (SELECT 1 FROM journal_evidence j WHERE j.session_id=c.session_id)
        GROUP BY c.session_id
        HAVING count(*)=1 AND bool_and(e.owner_id=c.owner_id AND e.team_id=c.team_id AND e.fence>0
          AND e.execution_id<>'00000000-0000-0000-0000-000000000000'::uuid
          AND e.owner_id<>'00000000-0000-0000-0000-000000000000'::uuid
          AND e.team_id<>'00000000-0000-0000-0000-000000000000'::uuid
          AND e.session_id<>'00000000-0000-0000-0000-000000000000'::uuid)
    )
    UPDATE interactive_cursors c SET execution_id=u.execution_id,fence=u.fence
    FROM unique_scope u WHERE c.session_id=u.session_id AND c.execution_id IS NULL AND c.fence=0
    `).Error
}
