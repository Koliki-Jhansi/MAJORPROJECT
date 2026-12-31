import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, Users } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { extractApiError } from '../services/apiClient';
import { fetchUsers, updateUserAccess } from '../services/authService';

export default function UserManagementPage() {
  const { user: currentUser } = useAuth();
  const isAdmin = (currentUser?.role || '').toLowerCase() === 'admin';

  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadUsers = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const data = await fetchUsers();
      setUsers(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  async function handleRoleChange(targetUser, nextRole) {
    if (nextRole === targetUser.role) return;
    setUpdatingId(targetUser.id);
    setError('');
    setNotice('');
    try {
      const updated = await updateUserAccess(targetUser.id, { role: nextRole });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setNotice(`Updated role for ${updated.username} to ${updated.role}.`);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleToggleStatus(targetUser) {
    const nextActive = !targetUser.is_active;
    setUpdatingId(targetUser.id);
    setError('');
    setNotice('');
    try {
      const updated = await updateUserAccess(targetUser.id, { is_active: nextActive });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setNotice(
        `${updated.username} account is now ${updated.is_active ? 'Active' : 'Disabled'}.`
      );
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setUpdatingId(null);
    }
  }

  if (!isAdmin) {
    return (
      <div className="dashboard-stack">
        <section className="panel" aria-label="Administrator Access Required">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
            <ShieldAlert size={20} style={{ color: '#f97316' }} />
            <h1 className="panel-title" style={{ margin: 0 }}>
              Administrator Access Required
            </h1>
          </div>
          <p className="panel-desc" style={{ marginBottom: 0 }}>
            User management is restricted to administrator accounts. Your current role is{' '}
            <strong>{currentUser?.role || 'analyst'}</strong>.
          </p>
        </section>
      </div>
    );
  }

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">User Management</h1>
          <p className="dashboard-subheading">
            Manage registered SOC analyst and administrator accounts, roles, and access status.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={loadUsers}
          disabled={loading}
        >
          <RefreshCw size={15} className={loading ? 'spin' : ''} />
          <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
        </button>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{error}</span>
        </div>
      ) : null}

      {notice ? (
        <div className="alert alert-success" role="status">
          <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{notice}</span>
        </div>
      ) : null}

      <section className="panel" aria-label="Registered Users">
        <div className="panel-header-row" style={{ marginBottom: 14 }}>
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Users size={18} />
            <span>Registered Accounts ({users.length})</span>
          </h2>
        </div>

        {loading ? (
          <p className="panel-desc">Loading registered users...</p>
        ) : users.length === 0 ? (
          <div className="empty-state">No registered user accounts found.</div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Username</th>
                  <th>Email</th>
                  <th>Full Name</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const isSelf = u.id === currentUser?.id;
                  const busy = updatingId === u.id;
                  return (
                    <tr key={u.id}>
                      <td className="mono">#{u.id}</td>
                      <td style={{ fontWeight: 600 }}>
                        {u.username}{' '}
                        {isSelf ? <span className="badge badge-cyan">You</span> : null}
                      </td>
                      <td className="mono">{u.email}</td>
                      <td>{u.full_name || '—'}</td>
                      <td>
                        <select
                          className="form-select"
                          style={{ width: 'auto', minWidth: 115, padding: '4px 8px' }}
                          aria-label={`Role for ${u.username}`}
                          value={u.role}
                          disabled={busy || isSelf}
                          title={isSelf ? 'You cannot change your own role' : 'Change user role'}
                          onChange={(e) => handleRoleChange(u, e.target.value)}
                        >
                          <option value="analyst">analyst</option>
                          <option value="admin">admin</option>
                        </select>
                      </td>
                      <td>
                        <span className={`badge ${u.is_active ? 'badge-success' : 'badge-danger'}`}>
                          {u.is_active ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: '0.82rem' }}>
                        {u.created_at ? new Date(u.created_at).toLocaleDateString() : '—'}
                      </td>
                      <td>
                        <button
                          type="button"
                          className={`btn btn-sm ${u.is_active ? 'btn-ghost' : 'btn-primary'}`}
                          disabled={busy || isSelf}
                          title={
                            isSelf
                              ? 'You cannot disable your own account'
                              : u.is_active
                              ? 'Disable user account'
                              : 'Enable user account'
                          }
                          onClick={() => handleToggleStatus(u)}
                        >
                          {busy ? 'Saving...' : u.is_active ? 'Disable' : 'Enable'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
