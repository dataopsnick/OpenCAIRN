export interface ArxivDiscipline {
  archiveCode: string;
  name: string;
  description: string;
}

export interface ArxivTopic {
  subjectClass: string;
  archiveCode: string;
  disciplineName: string;
  name: string;
}

export const ALPHABET = 'abcdefghijklmnopqrstuvwxyz'.split('');

/**
 * arXiv-style Archive (Discipline) directory.
 */
export const ARXIV_DISCIPLINES: ArxivDiscipline[] = [
  { archiveCode: 'astro-ph', name: 'Astrophysics', description: 'Cosmology, galaxies, instrumentation, and planetary astrophysics' },
  { archiveCode: 'bio', name: 'Biophysics & Computational Biology', description: 'Structural biology, systems modeling, and cellular dynamics' },
  { archiveCode: 'cond-mat', name: 'Condensed Matter', description: 'Mesoscale systems, superconductivity, and statistical mechanics' },
  { archiveCode: 'cs', name: 'Computer Science', description: 'Cryptography, distributed systems, algorithms, languages, and AI' },
  { archiveCode: 'econ', name: 'Economics', description: 'Econometrics, theoretical economics, and mechanism design' },
  { archiveCode: 'eess', name: 'Electrical Engineering and Systems Science', description: 'Signal processing, audio/image processing, and control systems' },
  { archiveCode: 'gr-qc', name: 'General Relativity and Quantum Cosmology', description: 'Gravitational waves, classical and quantum gravity' },
  { archiveCode: 'hep-th', name: 'High Energy Physics', description: 'Theoretical, lattice, and experimental particle physics' },
  { archiveCode: 'math', name: 'Mathematics', description: 'Combinatorics, number theory, algebra, probability, and analysis' },
  { archiveCode: 'nlin', name: 'Nonlinear Sciences', description: 'Chaotic dynamics, pattern formation, and integrable systems' },
  { archiveCode: 'nucl-th', name: 'Nuclear Physics', description: 'Nuclear theory and experimental nuclear structure' },
  { archiveCode: 'physics', name: 'Physics', description: 'Computational physics, optics, fluid dynamics, and instrumentation' },
  { archiveCode: 'q-bio', name: 'Quantitative Biology', description: 'Biomolecules, genomics, neuroscience, and quantitative methods' },
  { archiveCode: 'q-fin', name: 'Quantitative Finance', description: 'Mathematical finance, risk management, and market microstructure' },
  { archiveCode: 'quant-ph', name: 'Quantum Physics', description: 'Quantum information, entanglement, and quantum algorithms' },
  { archiveCode: 'stat', name: 'Statistics', description: 'Statistical methodology, machine learning theory, and computation' },
];

/**
 * arXiv-style Subject Class (Topic) directory mapped to parent archives.
 */
export const ARXIV_TOPICS: ArxivTopic[] = [
  { subjectClass: 'math.AG', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Algebraic Geometry' },
  { subjectClass: 'cs.AI', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Artificial Intelligence' },
  { subjectClass: 'astro-ph.CO', archiveCode: 'astro-ph', disciplineName: 'Astrophysics', name: 'Astrophysics & Cosmology' },
  { subjectClass: 'q-bio.BM', archiveCode: 'q-bio', disciplineName: 'Quantitative Biology', name: 'Biomolecules' },
  { subjectClass: 'physics.bio-ph', archiveCode: 'physics', disciplineName: 'Physics', name: 'Biological Physics' },
  { subjectClass: 'math.CO', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Combinatorics' },
  { subjectClass: 'cs.CC', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Computational Complexity' },
  { subjectClass: 'physics.comp-ph', archiveCode: 'physics', disciplineName: 'Physics', name: 'Computational Physics' },
  { subjectClass: 'cs.CV', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Computer Vision and Pattern Recognition' },
  { subjectClass: 'cs.CR', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Cryptography and Security' },
  { subjectClass: 'cs.DS', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Data Structures and Algorithms' },
  { subjectClass: 'cs.DC', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Distributed, Parallel, and Cluster Computing' },
  { subjectClass: 'econ.EM', archiveCode: 'econ', disciplineName: 'Economics', name: 'Econometrics' },
  { subjectClass: 'cs.ET', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Emerging Technologies' },
  { subjectClass: 'cs.FL', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Formal Languages and Automata Theory' },
  { subjectClass: 'cs.GT', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Game Theory' },
  { subjectClass: 'q-bio.GN', archiveCode: 'q-bio', disciplineName: 'Quantitative Biology', name: 'Genomics' },
  { subjectClass: 'cs.AR', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Hardware Architecture' },
  { subjectClass: 'cs.HC', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Human-Computer Interaction' },
  { subjectClass: 'cs.IT', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Information Theory' },
  { subjectClass: 'eess.IV', archiveCode: 'eess', disciplineName: 'Electrical Engineering and Systems Science', name: 'Image and Video Processing' },
  { subjectClass: 'cs.LO', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Logic in Computer Science' },
  { subjectClass: 'stat.ML', archiveCode: 'stat', disciplineName: 'Statistics', name: 'Machine Learning' },
  { subjectClass: 'q-fin.MF', archiveCode: 'q-fin', disciplineName: 'Quantitative Finance', name: 'Mathematical Finance' },
  { subjectClass: 'stat.ME', archiveCode: 'stat', disciplineName: 'Statistics', name: 'Methodology' },
  { subjectClass: 'cs.NI', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Networking and Internet Architecture' },
  { subjectClass: 'q-bio.NC', archiveCode: 'q-bio', disciplineName: 'Quantitative Biology', name: 'Neurons and Cognition' },
  { subjectClass: 'math.NT', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Number Theory' },
  { subjectClass: 'math.OC', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Optimization and Control' },
  { subjectClass: 'physics.optics', archiveCode: 'physics', disciplineName: 'Physics', name: 'Optics' },
  { subjectClass: 'math.PR', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Probability' },
  { subjectClass: 'cs.PL', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Programming Languages' },
  { subjectClass: 'quant-ph.QC', archiveCode: 'quant-ph', disciplineName: 'Quantum Physics', name: 'Quantum Computing and Cryptography' },
  { subjectClass: 'q-bio.QM', archiveCode: 'q-bio', disciplineName: 'Quantitative Biology', name: 'Quantitative Methods' },
  { subjectClass: 'q-fin.RM', archiveCode: 'q-fin', disciplineName: 'Quantitative Finance', name: 'Risk Management' },
  { subjectClass: 'cs.RO', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Robotics' },
  { subjectClass: 'eess.SP', archiveCode: 'eess', disciplineName: 'Electrical Engineering and Systems Science', name: 'Signal Processing' },
  { subjectClass: 'cs.SE', archiveCode: 'cs', disciplineName: 'Computer Science', name: 'Software Engineering' },
  { subjectClass: 'econ.TH', archiveCode: 'econ', disciplineName: 'Economics', name: 'Theoretical Economics' },
  { subjectClass: 'math.GT', archiveCode: 'math', disciplineName: 'Mathematics', name: 'Topology and Geometry' },
];
