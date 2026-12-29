// Canonical agent release metadata is shared by the Worker and release tooling.
// The one historical tag is already signed/published, and is never rebuilt.
const semver=/^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
export function validateAgentRelease(value) {
  if (!value || typeof value!=='object' || Array.isArray(value) ||
      Object.keys(value).length!==2 || !Object.hasOwn(value,'version') || !Object.hasOwn(value,'tag')) return null;
  const {version,tag}=value;
  if (typeof version!=='string' || typeof tag!=='string' || version.trim()!==version || !semver.test(version)) return null;
  const legacy=tag==='v1.2.1' && tag==='v'+version;
  const [major,minor,patch]=version.split('.').map(Number);
  const newer=major>1 || major===1 && (minor>2 || minor===2 && patch>1);
  if (!legacy && (!newer || tag!=='agent-v'+version)) return null;
  return {version,tag,legacy};
}
