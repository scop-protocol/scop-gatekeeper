import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020, { type ErrorObject, type ValidateFunction } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import type {
  SCOPAccessRequest,
  SCOPAccessResponse,
  SCOPDiscoveryDocument,
  SCOPGatekeeperPolicy,
  SCOPProblemDetails,
  SCOPSessionJWTClaims,
} from "../types.js";

const SCHEMA_FILES = [
  "access-request.schema.json",
  "access-response.schema.json",
  "discovery.schema.json",
  "gatekeeper-policy.schema.json",
  "problem-details.schema.json",
  "session-token-claims.schema.json",
  "social-projection.schema.json",
] as const;

export type SchemaName = (typeof SCHEMA_FILES)[number];

export interface ValidationResult<T> {
  valid: boolean;
  data?: T;
  errors: string[];
}

function findRepoRoot(startDir: string): string {
  let dir = path.resolve(startDir);
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, "package.json"))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return path.resolve(startDir);
}

export function resolveSpecSchemasDir(customDir?: string): string {
  if (customDir) {
    return path.resolve(customDir);
  }
  if (process.env.SCOP_SPEC_SCHEMAS_DIR) {
    return path.resolve(process.env.SCOP_SPEC_SCHEMAS_DIR);
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = findRepoRoot(currentDir);
  return path.resolve(repoRoot, "..", "scop-spec", "schemas");
}

function formatAjvErrors(errors: ErrorObject[] | null | undefined): string[] {
  if (!errors || errors.length === 0) return [];
  return errors.map((err) => {
    const loc = err.instancePath || "/";
    return `${loc} ${err.message ?? "validation failed"}`.trim();
  });
}

export class SCOPSchemaValidator {
  private readonly ajv: Ajv2020.default;
  private readonly validators = new Map<string, ValidateFunction>();
  public readonly schemasDir: string;

  constructor(schemasDir?: string) {
    this.schemasDir = resolveSpecSchemasDir(schemasDir);
    this.ajv = new Ajv2020.default({
      allErrors: true,
      strict: false,
      validateFormats: true,
    });
    addFormats.default(this.ajv);

    for (const file of SCHEMA_FILES) {
      const fullPath = path.join(this.schemasDir, file);
      if (!fs.existsSync(fullPath)) {
        throw new Error(
          `Missing SCOP schema file at ${fullPath}. Ensure ../scop-spec is checked out as a sibling repository.`
        );
      }
      const schema = JSON.parse(fs.readFileSync(fullPath, "utf8")) as Record<string, unknown>;
      const validate = this.ajv.compile(schema);
      this.validators.set(file, validate);
      if (typeof schema.$id === "string") {
        this.validators.set(schema.$id, validate);
      }
    }
  }

  public validate<T>(schemaName: SchemaName | string, payload: unknown): ValidationResult<T> {
    const validate = this.validators.get(schemaName);
    if (!validate) {
      throw new Error(`Unknown SCOP schema: ${schemaName}`);
    }
    const ok = validate(payload);
    if (ok) {
      return { valid: true, data: payload as T, errors: [] };
    }
    return { valid: false, errors: formatAjvErrors(validate.errors) };
  }

  public validateAccessRequest(payload: unknown): ValidationResult<SCOPAccessRequest> {
    return this.validate<SCOPAccessRequest>("access-request.schema.json", payload);
  }

  public validateAccessResponse(payload: unknown): ValidationResult<SCOPAccessResponse> {
    return this.validate<SCOPAccessResponse>("access-response.schema.json", payload);
  }

  public validateDiscoveryDocument(payload: unknown): ValidationResult<SCOPDiscoveryDocument> {
    return this.validate<SCOPDiscoveryDocument>("discovery.schema.json", payload);
  }

  public validateGatekeeperPolicy(payload: unknown): ValidationResult<SCOPGatekeeperPolicy> {
    return this.validate<SCOPGatekeeperPolicy>("gatekeeper-policy.schema.json", payload);
  }

  public validateProblemDetails(payload: unknown): ValidationResult<SCOPProblemDetails> {
    return this.validate<SCOPProblemDetails>("problem-details.schema.json", payload);
  }

  public validateSessionTokenClaims(payload: unknown): ValidationResult<SCOPSessionJWTClaims> {
    return this.validate<SCOPSessionJWTClaims>("session-token-claims.schema.json", payload);
  }
}

let defaultValidator: SCOPSchemaValidator | undefined;

export function getDefaultSchemaValidator(): SCOPSchemaValidator {
  if (!defaultValidator) {
    defaultValidator = new SCOPSchemaValidator();
  }
  return defaultValidator;
}
