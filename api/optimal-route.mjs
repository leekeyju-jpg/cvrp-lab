import { createHash, timingSafeEqual } from 'node:crypto';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const expected = process.env.CVRP_ADMIN_PASSWORD;
  const solutions = process.env.CVRP_OPTIMAL_ROUTES;
  if (!expected || !solutions) {
    return res.status(503).json({ error: 'Answer service unavailable' });
  }
  const { password, problem } = req.body || {};
  if (typeof password !== 'string' || password.length > 128 || typeof problem !== 'string' || problem.length > 64) {
    return res.status(400).json({ error: 'Invalid request' });
  }
  const digest = value => createHash('sha256').update(value).digest();
  if (!timingSafeEqual(digest(password), digest(expected))) {
    return res.status(401).json({ error: 'Invalid password' });
  }
  try {
    const routes = JSON.parse(solutions);
    const problemKeys = {"problem-1":"P-n19-k2","problem-2":"E-n22-k4","problem-3":"E-n23-k3","problem-4":"A-n32-k5","problem-5":"E-n33-k4","problem-6":"B-n44-k7","problem-7":"P-n45-k5","problem-8":"A-n46-k7","problem-9":"A-n48-k7","problem-10":"B-n50-k7"};
    const key = Object.hasOwn(problemKeys, problem) ? problemKeys[problem] : problem;
    if (!Object.hasOwn(routes, key)) {
      return res.status(404).json({ error: 'Unknown problem' });
    }
    return res.status(200).json({ routes: routes[key] });
  } catch {
    return res.status(503).json({ error: 'Answer service unavailable' });
  }
}
