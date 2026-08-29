import React, { useEffect, useRef, useState } from 'react'
import { connectRelaySocket, fetchPendingActions, respondToAction, isRelayConfigured } from '../lib/relayApi'
import { getStoredCredentialId } from '../lib/authKey'
import { signApprovalDecision } from '../lib/webauthnFlow'

const TIER_COLOR = {
  LOW: 'var(--color-success)',
  MEDIUM: 'var(--color-warning)',
  HIGH: 'var(--color-danger)',
}

function RiskBadge({ policy }) {
  if (!policy) return null
  const color = TIER_COLOR[policy.tier] || 'var(--color-warning)'
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        fontSize: '0.7rem',
        fontWeight: 800,
        letterSpacing: '0.08em',
        textTransform: 'uppercase',
        color,
        border: `1px solid ${color}`,
        borderRadius: '999px',
        padding: '2px 10px',
      }}
    >
      {policy.tier} · {policy.score}/100
    </span>
  )
}

function PendingActionCard({ action, onDecide, busy }) {
  const { payload, policy } = action.action
  return (
    <div
      style={{
        border: '1px solid var(--color-accent-border)',
        borderRadius: '8px',
        padding: '16px',
        display: 'flex',
        flexDirection: 'column',
        gap: '10px',
        marginBottom: '14px',
        background: 'var(--color-accent-dim)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
        <span style={{ fontSize: '0.7rem', letterSpacing: '0.1em', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
          {payload.type}
        </span>
        <RiskBadge policy={policy} />
      </div>

      <code style={{ fontSize: '0.9rem', color: 'var(--text-primary)', wordBreak: 'break-word' }}>
        {payload.command}
      </code>
      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', wordBreak: 'break-word' }}>
        target: {payload.target}
      </div>

      {policy?.reasons?.length ? (
        <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
          {policy.reasons.slice(0, 4).map((reason, index) => (
            <li key={index}>{reason}</li>
          ))}
        </ul>
      ) : null}

      <div style={{ display: 'flex', gap: '10px', marginTop: '4px' }}>
        <button
          type="button"
          className="editorial-btn"
          disabled={busy}
          onClick={() => onDecide(action, 'approved')}
          style={{ flex: 1, opacity: busy ? 0.6 : 1 }}
          aria-label="Approve"
        >
          <span className="btn-label-text">APPROVE</span>
          <span className="btn-label-arrow">→</span>
        </button>
        <button
          type="button"
          className="editorial-btn"
          disabled={busy}
          onClick={() => onDecide(action, 'denied')}
          style={{ flex: 1, opacity: busy ? 0.6 : 1, borderColor: 'var(--color-danger)', color: 'var(--color-danger)' }}
          aria-label="Deny"
        >
          <span className="btn-label-text">DENY</span>
          <span className="btn-label-arrow">→</span>
        </button>
      </div>
    </div>
  )
}

export default function PendingActionsSection() {
  const [actions, setActions] = useState([])
  const [busyActionId, setBusyActionId] = useState(null)
  const [errorMessage, setErrorMessage] = useState('')
  const [connected, setConnected] = useState(false)
  const socketRef = useRef(null)

  useEffect(() => {
    let cancelled = false
    let pollTimer = null

    const refreshPending = async () => {
      if (!isRelayConfigured() || !getStoredCredentialId()) return
      try {
        const pending = await fetchPendingActions()
        if (!cancelled) setActions(pending || [])
      } catch {
        // Socket.IO remains the primary realtime path. Polling is a best-effort
        // fallback and should not replace an already displayed snapshot.
      }
    }

    const connect = () => {
      if (!isRelayConfigured() || !getStoredCredentialId()) return

      const socket = connectRelaySocket()
      socketRef.current = socket

      const onConnect = () => {
        setConnected(true)
        void refreshPending()
      }
      const onDisconnect = () => setConnected(false)
      const onPending = (pending) => setActions(pending || [])
      const onNew = (action) =>
        setActions((current) =>
          current.some((a) => a.action.action_id === action.action.action_id)
            ? current
            : [...current, action]
        )

      socket.on('connect', onConnect)
      socket.on('disconnect', onDisconnect)
      socket.on('actions:pending', onPending)
      socket.on('action:new', onNew)

      if (socket.connected) onConnect()

      pollTimer = window.setInterval(refreshPending, 2000)

      return () => {
        socket.off('connect', onConnect)
        socket.off('disconnect', onDisconnect)
        socket.off('actions:pending', onPending)
        socket.off('action:new', onNew)
        if (pollTimer !== null) window.clearInterval(pollTimer)
        pollTimer = null
      }
    }

    let disconnect = connect()
    const onPaired = () => {
      if (cancelled || disconnect) return
      disconnect = connect()
    }
    window.addEventListener('agentgate:paired', onPaired)

    return () => {
      cancelled = true
      window.removeEventListener('agentgate:paired', onPaired)
      disconnect?.()
      if (pollTimer !== null) window.clearInterval(pollTimer)
    }
  }, [])

  const handleDecide = async (action, decision) => {
    setErrorMessage('')
    setBusyActionId(action.action.action_id)
    try {
      const token = await signApprovalDecision(action.action, decision)
      await respondToAction(action.action.action_id, token)
      setActions((current) => current.filter((a) => a.action.action_id !== action.action.action_id))
    } catch (error) {
      setErrorMessage(error?.message || `Failed to ${decision === 'approved' ? 'approve' : 'deny'} action.`)
    } finally {
      setBusyActionId(null)
    }
  }

  const isPaired = Boolean(getStoredCredentialId())

  return (
    <section className="editorial-section">
      <div className="section-meta">
        <span className="section-num">02 / HUMAN APPROVAL</span>
        <h2 className="section-title">/PENDING ACTIONS</h2>
      </div>

      {!isPaired ? (
        <>
          <div className="stat-display">
            <div className="stat-number">00</div>
            <div className="stat-status">DEVICE NOT PAIRED</div>
          </div>
          <div className="section-body">
            <p className="section-desc">Register this device above before AgentGate can send it actions to approve.</p>
          </div>
        </>
      ) : actions.length === 0 ? (
        <>
          <div className="stat-display">
            <div className="stat-number">00</div>
            <div className="stat-status">{connected ? 'NO ACTIONS WAITING' : 'CONNECTING…'}</div>
          </div>
          <div className="section-body">
            <p className="section-desc">
              AI actions requiring human authorization will appear here. When a running coding
              agent triggers a gate rule, execution will pause until you verify and approve the changes.
            </p>
          </div>
        </>
      ) : (
        <div className="section-body" style={{ marginBottom: 0 }}>
          {actions.map((action) => (
            <PendingActionCard
              key={action.action.action_id}
              action={action}
              onDecide={handleDecide}
              busy={busyActionId === action.action.action_id}
            />
          ))}
        </div>
      )}

      {errorMessage ? (
        <div style={{ color: 'var(--color-danger)', fontSize: '0.78rem', letterSpacing: '0.04em' }}>{errorMessage}</div>
      ) : null}
    </section>
  )
}
