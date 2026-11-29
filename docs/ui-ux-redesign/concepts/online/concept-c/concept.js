window.CONCEPT = {
  id: 'c',
  name: 'Command',
  tagline: 'An enterprise operations console — maximum operational visibility and density.',
  nav: 'command',
  density: 'compact',
  findingsView: 'table',
  hasInspector: true,
  themes: ['dark'],
  rationale: {
    philosophy: 'Treat the dashboard as a live ops console (Grafana / Datadog / mature security platforms): a persistent icon rail, a top status strip carrying scan/coverage/cost at all times, and a persistent right inspector for drill-down without losing context. Findings become a dense, sortable data table; coverage becomes a heatmap; the world-model graph reads as real-time monitoring. Compact spacing and a monospace-forward, slate-navy ops palette maximise information per screen.',
    bestFor: 'Power operators running long engagements who want the most data on screen, fast scanning of large finding sets, and persistent situational awareness.',
    tradeoff: 'The densest and most specialised direction — highest learning curve, least approachable for occasional users, and dark-only by design. The persistent inspector costs horizontal space on smaller laptops.'
  }
};
