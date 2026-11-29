import { initials, type User } from "../user.ts";

export function Profile({ user }: { user: User }) {
  const rows: [string, string][] = [
    ["Name", user.name],
    ["Email", user.email],
    ["Job title", user.jobTitle],
    ["Department", user.department],
    ["Organization", user.tenant],
  ];
  return (
    <section className="card">
      <div className="profile-header">
        <span className="avatar large">{initials(user.name)}</span>
        <div>
          <h2>{user.name}</h2>
          <p className="muted">{user.jobTitle}</p>
        </div>
      </div>
      <dl className="facts">
        {rows.map(([label, value]) => (
          <div key={label} className="fact">
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
        <div className="fact">
          <dt>Roles</dt>
          <dd>
            {user.roles.map((role) => (
              <span key={role} className="badge">
                {role}
              </span>
            ))}
          </dd>
        </div>
      </dl>
    </section>
  );
}
