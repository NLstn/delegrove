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

// migrateInteractiveSegments copies a previously bound cursor only if no
// retained scope-bearing row contradicts it. A completely pruned cursor
// retains its immutable revision-12 binding. Ambiguous or unbound cursors
// remain in the legacy table, quarantined from new admission. No historical
// event, command, credential or sequence is moved or relabeled.
func migrateInteractiveSegments(tx *gorm.DB) error {
	return tx.Exec(`
 WITH evidence AS MATERIALIZED (
    SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_events
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_commands
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_permissions
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_native_sessions
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_finishes
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_finish_proofs
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_runtime_grants
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_native_checkpoints
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_suspend_intents
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_workspace_checkpoints
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_suspend_stop_proofs
    UNION SELECT session_id, execution_id, owner_id, team_id, fence FROM interactive_workspace_checkpoint_proofs
 )
 INSERT INTO interactive_segment_cursors
 (execution_id, session_id, owner_id, team_id, fence, ordinal, origin_sequence, origin_command_sequence, last_sequence, replay_floor, last_command_sequence)
 SELECT c.execution_id, c.session_id, c.owner_id, c.team_id, c.fence, 1, 0, 0, c.last_sequence, c.replay_floor, c.last_command_sequence
 FROM interactive_cursors c
 WHERE c.execution_id IS NOT NULL AND c.fence > 0
   AND c.execution_id <> '00000000-0000-0000-0000-000000000000'::uuid
   AND c.session_id <> '00000000-0000-0000-0000-000000000000'::uuid
   AND c.owner_id <> '00000000-0000-0000-0000-000000000000'::uuid
   AND c.team_id <> '00000000-0000-0000-0000-000000000000'::uuid
   AND NOT EXISTS (SELECT 1 FROM interactive_cursors d WHERE d.execution_id=c.execution_id AND d.session_id<>c.session_id)
   AND NOT EXISTS (SELECT 1 FROM evidence e WHERE (e.session_id=c.session_id OR e.execution_id=c.execution_id)
       AND (e.session_id<>c.session_id OR e.execution_id<>c.execution_id OR e.owner_id<>c.owner_id OR e.team_id<>c.team_id OR e.fence<>c.fence))
   AND NOT EXISTS (SELECT 1 FROM interactive_events e WHERE e.session_id=c.session_id AND e.sequence>c.last_sequence)
   AND NOT EXISTS (SELECT 1 FROM interactive_commands e WHERE e.session_id=c.session_id AND e.sequence>c.last_command_sequence)
 ON CONFLICT DO NOTHING
 `).Error
}
