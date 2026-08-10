export async function deliverTestEvent(request: { body: { callbackUrl: string } }) {
  const callbackUrl = request.body.callbackUrl;
  const response = await fetch(callbackUrl, {
    method: "POST",
    body: JSON.stringify({ event: "test" }),
  });
  return response.status;
}
