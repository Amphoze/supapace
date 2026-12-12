package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// FleetAdmission is the node's admission headroom as one answer, the figures
// a coordinator compares when it picks a node: the memory and process
// ceilings with what the counted projects and their services hold, the
// proxy's connection ceiling with what the counted projects' shares and the
// proxy's fixed terms hold, and the slices neither a project nor an unexpired
// hold occupies. Used figures are those a create's admission counts
// (CheckAdmission): a project created and not placed yet holds its share too.
type FleetAdmission struct {
	MemAllocMB, MemUsedMB int64
	PidsAlloc, PidsUsed   int64
	ConnAlloc, ConnUsed   int64
	FreeSlices            int64
}

// FleetAdmission reads the figures of the node with the store id node; "" is
// the node row there is. No such node is ErrNotFound.
func (s *Store) FleetAdmission(ctx context.Context, node string) (FleetAdmission, error) {
	var a FleetAdmission
	err := s.tx(ctx, func(tx pgx.Tx) error {
		var slices int64
		if err := tx.QueryRow(ctx, `select id, mem_alloc_mb, pids_alloc, conn_alloc, 1 << (slice_prefix - masklen(project_block))
			from node where $1 = '' or id = $1 order by id limit 1`, node).
			Scan(&node, &a.MemAllocMB, &a.PidsAlloc, &a.ConnAlloc, &slices); err != nil {
			return err
		}
		var conns int64
		if err := tx.QueryRow(ctx, `select coalesce(sum(mem_mb), 0), coalesce(sum(pids), 0), coalesce(sum(conns), 0)
			from project p where node_id = $1 and `+counted, node).
			Scan(&a.MemUsedMB, &a.PidsUsed, &conns); err != nil {
			return err
		}
		svcMem, svcPids, err := svcTerm(ctx, tx, node, "", true)
		if err != nil {
			return err
		}
		a.MemUsedMB, a.PidsUsed, a.ConnUsed = a.MemUsedMB+svcMem, a.PidsUsed+svcPids, conns+poolcfg.ProxyFixedConns
		var taken int64
		if err := tx.QueryRow(ctx, `select count(*) from (
				select subnet_index from project where node_id = $1 and subnet_index is not null
				union select subnet_index from slice_hold where node_id = $1 and free_after > now()) t`, node).Scan(&taken); err != nil {
			return err
		}
		a.FreeSlices = max(slices-taken, 0)
		return nil
	})
	if err != nil {
		return FleetAdmission{}, fmt.Errorf("store: fleet admission: %w", wrap(err))
	}
	return a, nil
}
