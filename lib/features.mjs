export const DEFAULT_INSTITUTION_FEATURES = Object.freeze({
  hostelManagement: true,
  schoolOperations: true,
  feeManagement: true,
  parentPortal: true,
  locationMonitoring: true
});

export const INSTITUTION_FEATURE_LABELS = Object.freeze({
  hostelManagement: "Hostel management",
  schoolOperations: "School operations",
  feeManagement: "Fee management",
  parentPortal: "Parent portal",
  locationMonitoring: "Location and zone monitoring"
});

export function normalizeInstitutionFeatures(value) {
  if (value === undefined) return { ...DEFAULT_INSTITUTION_FEATURES };
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Choose enabled features for this institution.");
  }
  const unknownFeatures = Object.keys(value).filter((key) => !Object.hasOwn(DEFAULT_INSTITUTION_FEATURES, key));
  if (unknownFeatures.length) throw new TypeError("The feature selection contains an unknown feature.");
  const features = {};
  for (const feature of Object.keys(DEFAULT_INSTITUTION_FEATURES)) {
    if (typeof value[feature] !== "boolean") {
      throw new TypeError(`Choose whether ${INSTITUTION_FEATURE_LABELS[feature]} is enabled.`);
    }
    features[feature] = value[feature];
  }
  return features;
}

export function parseInstitutionFeatures(value) {
  if (value === undefined || value === null || value === "") return { ...DEFAULT_INSTITUTION_FEATURES };
  let features = value;
  if (typeof value === "string") {
    try {
      features = JSON.parse(value);
    } catch {
      throw new Error("The institution feature configuration is invalid JSON.");
    }
  }
  try {
    return normalizeInstitutionFeatures(features);
  } catch (error) {
    throw new Error(`The institution feature configuration is invalid: ${error.message}`);
  }
}
