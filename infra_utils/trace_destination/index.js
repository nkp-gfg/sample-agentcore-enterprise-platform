"use strict";

// Custom resource handler for CloudWatch Transaction Search.
//
// Any principal allowed lambda:InvokeFunction on this function can call it,
// not only CloudFormation, so nothing in the event may choose what runs: the
// only AWS call is UpdateTraceSegmentDestination to CloudWatchLogs.

const https = require("https");
const {
  XRayClient,
  UpdateTraceSegmentDestinationCommand,
} = require("@aws-sdk/client-xray");

const DESTINATION = "CloudWatchLogs";

async function setDestination() {
  try {
    await new XRayClient({}).send(
      new UpdateTraceSegmentDestinationCommand({ Destination: DESTINATION })
    );
  } catch (err) {
    // The API refuses a no-op ("The destination is already set to
    // CloudWatchLogs") with this code. check_observability.py check 1 is the
    // backstop for a genuinely failed set hiding behind it.
    if (!err || err.name !== "InvalidRequestException") throw err;
  }
}

function respond(event, status, reason) {
  const body = JSON.stringify({
    Status: status,
    Reason: String(reason || status).slice(0, 1024),
    PhysicalResourceId: process.env.PHYSICAL_RESOURCE_ID,
    StackId: event.StackId,
    RequestId: event.RequestId,
    LogicalResourceId: event.LogicalResourceId,
    Data: {},
  });
  const url = new URL(event.ResponseURL);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: "PUT",
        headers: {
          "content-type": "",
          "content-length": Buffer.byteLength(body),
        },
      },
      (res) => {
        res.resume();
        res.on("end", resolve);
      }
    );
    req.on("error", reject);
    req.end(body);
  });
}

exports.handler = async (event) => {
  let status = "SUCCESS";
  let reason = "";
  // No revert on Delete: the destination is account- and region-wide and
  // other workloads may depend on it by then.
  if (event.RequestType === "Create" || event.RequestType === "Update") {
    try {
      await setDestination();
    } catch (err) {
      status = "FAILED";
      reason = err && err.message ? err.message : String(err);
    }
  }
  await respond(event, status, reason);
};
