// Placeholder user. When Central IAM is integrated, this comes from the
// backend session (ID-token claims) instead of being hard-coded.

export interface User {
  name: string;
  email: string;
  jobTitle: string;
  department: string;
  tenant: string;
  roles: string[];
}

export const SAMPLE_USER: User = {
  name: "Alice Admin",
  email: "alice@example.test",
  jobTitle: "Operations Manager",
  department: "Operations",
  tenant: "Example Corp",
  roles: ["Viewer", "Editor"],
};

export function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? "")
    .join("");
}
