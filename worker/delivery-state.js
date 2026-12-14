// All calls run under the vehicle coordinator's exclusive mutation guard.
// KV is a compatibility projection, never the authority after migration.
export const deliveryOwnerKey = installationID => `delivery-owner:${installationID}`;

export async function mutateDelivery(storage, env, command) {
  const { installationID, vehicleHash, operation } = command;
  const key = deliveryOwnerKey(installationID);
  let owner = await storage.get(key);
  const enrollmentKey = `live-activity:${installationID}:${vehicleHash}`;
  if (operation === 'enroll') {
    if (!owner) {
      const raw = await env.INSTALLATIONS.get(enrollmentKey);
      owner = { enrollment: raw ? JSON.parse(raw) : null, tokens: {} };
    }
    const enrollment = { ...command.enrollment,
      enrollmentID: owner.enrollment?.enrollmentID || crypto.randomUUID() };
    owner = { ...owner, enrollment };
    await storage.put(key, owner);
    await env.INSTALLATIONS.put(enrollmentKey, JSON.stringify(enrollment));
    return { status: 200, enrollmentID: enrollment.enrollmentID };
  }
  if (operation === 'revoke') {
    if (!owner) {
      const raw = await env.INSTALLATIONS.get(enrollmentKey);
      owner = { enrollment: raw ? JSON.parse(raw) : null, tokens: {} };
    }
    // Old clients omit the ID. Their opt-out works, but a delayed ID-less
    // delete cannot be distinguished from a current delete after re-enrollment.
    if (owner?.enrollment && ((command.enrollmentID != null && command.enrollmentID !== owner.enrollment.enrollmentID) ||
        (command.enrollmentID == null && (owner.orderedCapable || Object.values(owner.tokens).some(t => t.sequence != null))))) return { status: 409 };
    await storage.put(key, { enrollment: null, tokens: {}, legacyDisabled: true,
      orderedCapable: !!owner.orderedCapable || Object.values(owner.tokens).some(t => t.sequence != null) });
    await env.INSTALLATIONS.delete(enrollmentKey);
    return { status: 200 };
  }
  if (!owner) {
    const raw = await env.INSTALLATIONS.get(enrollmentKey);
    owner = { enrollment: raw ? JSON.parse(raw) : null, tokens: {} };
  }
  if (!owner.enrollment || (operation !== 'legacyToken' && owner.enrollment.enrollmentID !== command.enrollmentID)) return { status: 409 };
  if (operation === 'preferences') {
    owner.enrollment = { ...owner.enrollment, ...command.preferences };
    await storage.put(key, owner);
    await env.INSTALLATIONS.put(enrollmentKey, JSON.stringify(owner.enrollment));
    return { status: 200 };
  }
  const { tokenKind, sequence, tokenVersionHash, activityID, apnsEnvironment } = command.token;
  if (apnsEnvironment !== owner.enrollment.apnsEnvironment) return { status: 409 };
  const previous = owner.tokens[tokenKind];
  if (operation === 'legacyToken') {
    // An ordered client fences all legacy kinds, including kinds it has not yet
    // registered. Legacy clients have no ordering; last arrival wins otherwise.
    if (owner.orderedCapable || Object.values(owner.tokens).some(t => t.sequence != null)) return { status: 409 };
    if ((previous?.invalidated || previous?.retired) && previous.tokenVersionHash === tokenVersionHash) return { status: 409 };
    owner.tokens[tokenKind] = { ...command.token, enrollmentID: owner.enrollment.enrollmentID };
    await storage.put(key, owner);
    return { status: 200 };
  }
  if ((previous?.invalidated || previous?.retired) && previous.tokenVersionHash === tokenVersionHash) return { status: 409 };
  if (previous && sequence <= previous.sequence) {
    const identical = sequence === previous.sequence && tokenVersionHash === previous.tokenVersionHash &&
      activityID === previous.activityID && apnsEnvironment === previous.apnsEnvironment;
    return { status: identical ? 200 : 409 };
  }
  // A different ActivityKit ID is not a token rotation. Never replace a working
  // target based solely on a client's arbitrary snapshot ordering.
  if (tokenKind === 'activity' && previous?.sequence != null && previous.activityID !== activityID && !previous.invalidated && !previous.retired) {
    return { status: 409 };
  }
  if (!owner.orderedCapable) {
    for (const [kind, token] of Object.entries(owner.tokens)) {
      if (token.sequence == null) delete owner.tokens[kind];
    }
  }
  owner.tokens[tokenKind] = { ...command.token, enrollmentID: command.enrollmentID };
  owner.orderedCapable = true;
  owner.legacyDisabled = true;
  await storage.put(key, owner);
  return { status: 200 };
}

