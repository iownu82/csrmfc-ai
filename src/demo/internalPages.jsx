/**
 * CSRMFC AI — Internal planning pages (demo / dev builds only)
 *
 * Deployment Guide (example DoD program scenario) and Product Roadmap are
 * internal planning material: roadmap targets, example scenarios and
 * strategy notes, not statements about the shipped product. They are not
 * shown to production users.
 *
 * Production builds alias this module to internalPages.stub.jsx
 * (vite.config.js); App.jsx hides nav entries whose page is null, and
 * deploy-frontend greps dist/ to enforce it.
 */
export { default as DeploymentArch } from '../components/DeploymentArch.jsx';
export { default as ProductRoadmap } from '../components/ProductRoadmap.jsx';
