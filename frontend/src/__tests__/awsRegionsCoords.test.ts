import { describe, it, expect } from "vitest";
import { AWS_REGION_COORDS } from "../utils/awsRegionsCoords";

describe("AWS_REGION_COORDS", () => {
  it("includes major US regions", () => {
    expect(AWS_REGION_COORDS["us-east-1"]).toBeDefined();
    expect(AWS_REGION_COORDS["us-west-2"]).toBeDefined();
  });

  it("includes EU + APAC regions", () => {
    expect(AWS_REGION_COORDS["eu-west-1"]).toBeDefined();
    expect(AWS_REGION_COORDS["ap-northeast-1"]).toBeDefined();
    expect(AWS_REGION_COORDS["ap-southeast-2"]).toBeDefined();
  });

  it("every coord is [longitude, latitude] tuple in valid range", () => {
    for (const [region, [lon, lat]] of Object.entries(AWS_REGION_COORDS)) {
      expect(typeof lon, region).toBe("number");
      expect(typeof lat, region).toBe("number");
      expect(lon, region).toBeGreaterThanOrEqual(-180);
      expect(lon, region).toBeLessThanOrEqual(180);
      expect(lat, region).toBeGreaterThanOrEqual(-90);
      expect(lat, region).toBeLessThanOrEqual(90);
    }
  });

  it("returns undefined for unknown region", () => {
    expect(AWS_REGION_COORDS["zz-fake-9"]).toBeUndefined();
  });

  it("has no duplicate region keys", () => {
    const keys = Object.keys(AWS_REGION_COORDS);
    expect(new Set(keys).size).toBe(keys.length);
  });
});
