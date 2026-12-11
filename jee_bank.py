"""demo-sample-jee-question-paper: 3,000 original JEE-style questions for demo mode.

Written from templates with random values, so every question is new text (none is copied from a real JEE paper).
Same shape as a real bank: 10 topics x 300, 40 setters x 75, difficulty 1-5. Used only by POST /demo/sample-bank,
which puts it straight into the database; it is never written to a file or served as a download.
"""
import csv, io, random

NAME = "demo-sample-jee-question-paper"
C = lambda r, *xs: r.choice(xs)
N = lambda r, a, b, s=1: r.randrange(a, b + 1, s)

TOPICS = {
    "Physics: Mechanics": [
        (2, lambda r: f"A block of mass {N(r,2,12)} kg rests on a rough horizontal floor with coefficient of friction {C(r,0.2,0.25,0.3,0.4,0.5)}. Find the least horizontal force needed to start it moving (g = 10 m/s^2)."),
        (3, lambda r: f"A ball is thrown at {N(r,10,40,5)} m/s at {C(r,30,37,45,53,60)} degrees to the horizontal from the top of a {N(r,5,60,5)} m tower. Find the time it takes to reach the ground."),
        (3, lambda r: f"A uniform {C(r,'disc','ring','solid sphere','hollow sphere')} of mass {N(r,1,10)} kg and radius {N(r,10,50,5)} cm rolls without slipping down a {C(r,30,37,45,53)} degree incline. Find its acceleration."),
        (4, lambda r: f"A {N(r,10,60,5)} g bullet moving at {N(r,200,600,50)} m/s embeds in a {N(r,1,6)} kg wooden block hanging on a {N(r,1,3)} m string. Find the maximum angle the string makes with the vertical."),
        (1, lambda r: f"A car accelerates uniformly from rest to {N(r,10,40,2)} m/s in {N(r,4,20)} s. Find the distance covered in this time."),
        (5, lambda r: f"A chain of length {N(r,1,4)} m and mass {N(r,1,8)} kg lies on a smooth table with {N(r,10,45,5)} cm hanging over the edge. Find its speed when it just leaves the table."),
        (2, lambda r: f"Two masses {N(r,1,8)} kg and {N(r,9,16)} kg hang over a light frictionless pulley (Atwood machine). Find the tension in the string."),
        (4, lambda r: f"A satellite orbits {N(r,200,2000,100)} km above the Earth's surface. Find its orbital period, taking R = 6400 km and g = 9.8 m/s^2 at the surface."),
    ],
    "Physics: Electricity and Magnetism": [
        (2, lambda r: f"Three resistors of {N(r,2,12)} ohm, {N(r,3,15)} ohm and {N(r,4,20)} ohm are joined in parallel across a {N(r,6,24,3)} V battery. Find the current drawn from the battery."),
        (3, lambda r: f"A parallel-plate capacitor of {N(r,2,20)} uF is charged to {N(r,10,200,10)} V and then joined to an uncharged {N(r,1,15)} uF capacitor. Find the energy lost."),
        (3, lambda r: f"A straight wire carries {N(r,2,20)} A. Find the magnetic field at a point {N(r,2,30)} cm from it, and its direction if the current flows {C(r,'north','south','upward','east')}."),
        (4, lambda r: f"An electron enters a uniform magnetic field of {C(r,0.1,0.2,0.5,1.0,1.5)} T at {N(r,1,9)}x10^6 m/s, at {C(r,30,45,60)} degrees to the field. Find the pitch of its helical path."),
        (4, lambda r: f"An LR circuit has L = {N(r,1,10)} H and R = {N(r,5,50,5)} ohm across a {N(r,6,24,6)} V source. Find the current {C(r,0.1,0.2,0.5,1.0)} s after the switch is closed."),
        (5, lambda r: f"A conducting rod of length {N(r,20,100,10)} cm slides at {N(r,2,10)} m/s on rails across a {C(r,0.2,0.4,0.5,0.8)} T field, with a {N(r,1,10)} ohm resistor across the rails. Find the force needed to keep it moving at constant speed."),
        (1, lambda r: f"Find the electric force between charges of {N(r,1,9)} uC and {N(r,1,9)} uC placed {N(r,5,50,5)} cm apart in air."),
        (2, lambda r: f"A cell of emf {C(r,1.5,2,3,6,9,12)} V and internal resistance {C(r,0.5,1,1.5,2)} ohm drives current through a {N(r,2,20)} ohm load. Find the terminal voltage."),
    ],
    "Physics: Optics and Modern Physics": [
        (2, lambda r: f"An object is placed {N(r,10,60,5)} cm in front of a {C(r,'concave','convex')} mirror of focal length {N(r,5,30,5)} cm. Find the position and nature of the image."),
        (3, lambda r: f"In Young's double-slit experiment the slits are {C(r,0.1,0.2,0.25,0.5,1.0)} mm apart and the screen is {C(r,0.5,1,1.5,2)} m away. With light of {N(r,400,700,50)} nm, find the fringe width."),
        (3, lambda r: f"Light of wavelength {N(r,200,500,20)} nm falls on a metal of work function {C(r,1.8,2.1,2.3,2.8,3.2,4.2)} eV. Find the stopping potential."),
        (4, lambda r: f"A ray enters a glass prism of angle {C(r,45,50,60,70)} degrees and refractive index {C(r,1.414,1.5,1.6,1.732)}. Find the angle of minimum deviation."),
        (2, lambda r: f"Find the de Broglie wavelength of an electron accelerated through {N(r,50,1000,50)} V."),
        (4, lambda r: f"A radioactive sample has a half-life of {N(r,2,60,2)} {C(r,'minutes','hours','days')}. Find the fraction left after {N(r,3,200)} {C(r,'minutes','hours','days')} in the same unit."),
        (5, lambda r: f"A hydrogen-like ion with Z = {N(r,2,5)} makes a transition from n = {N(r,4,7)} to n = {N(r,1,3)}. Find the wavelength of the photon emitted."),
        (1, lambda r: f"A convex lens of power {C(r,'+2','+2.5','+4','+5','+10')} D forms an image of an object placed {N(r,20,100,10)} cm away. Find the image distance."),
    ],
    "Physics: Heat and Thermodynamics": [
        (2, lambda r: f"{N(r,1,6)} mol of an ideal {C(r,'monatomic','diatomic')} gas is heated at constant {C(r,'volume','pressure')} from {N(r,250,350,10)} K to {N(r,360,600,20)} K. Find the heat supplied."),
        (3, lambda r: f"A Carnot engine works between {N(r,400,900,50)} K and {N(r,250,380,10)} K and takes in {N(r,100,2000,100)} J per cycle. Find the work done per cycle."),
        (3, lambda r: f"{N(r,50,500,50)} g of ice at {C(r,-5,-10,-20)} C is dropped into {N(r,200,1000,100)} g of water at {N(r,40,90,5)} C. Find the final temperature."),
        (4, lambda r: f"An ideal gas expands {C(r,'isothermally','adiabatically')} from {N(r,1,5)} L to {N(r,6,20)} L starting at {N(r,1,10)} atm and {N(r,280,400,10)} K. Find the work done by the gas (gamma = {C(r,1.4,1.67)})."),
        (1, lambda r: f"A steel rod {N(r,1,5)} m long is heated by {N(r,20,200,10)} C. Find its increase in length if alpha = 1.2x10^-5 per C."),
        (4, lambda r: f"A wall of {N(r,10,40,5)} cm brick and {N(r,2,10)} cm wood separates rooms at {N(r,25,40)} C and {N(r,-5,15)} C. Find the temperature at the interface (k brick = 0.6, k wood = 0.12 W/m K)."),
        (5, lambda r: f"{N(r,1,4)} mol of gas goes round a cycle: isobaric expansion to {N(r,2,4)} times the volume, isochoric cooling, then isothermal return. Find the efficiency of the cycle."),
        (2, lambda r: f"Find the rms speed of {C(r,'oxygen','nitrogen','helium','hydrogen','argon')} molecules at {N(r,200,800,25)} K."),
    ],
    "Chemistry: Physical": [
        (2, lambda r: f"Find the pH of a {C(r,0.001,0.005,0.01,0.02,0.05,0.1)} M solution of {C(r,'HCl','HNO3','NaOH','KOH')} at 25 C."),
        (3, lambda r: f"A first-order reaction is {N(r,20,90,10)} percent complete in {N(r,10,120,5)} min. Find its rate constant and half-life."),
        (3, lambda r: f"Find the emf at 298 K of the cell Zn | Zn2+ ({C(r,0.01,0.1,0.5,1.0)} M) || Cu2+ ({C(r,0.001,0.01,0.1,1.0)} M) | Cu, given E0 = 1.10 V."),
        (4, lambda r: f"For N2 + 3H2 = 2NH3, Kc = {C(r,0.5,1.2,2.4,6.0)} at {N(r,400,800,50)} K. Find Kp at the same temperature."),
        (1, lambda r: f"Find the number of moles in {N(r,5,200,5)} g of {C(r,'NaCl','CaCO3','H2SO4','glucose','CO2','NH3')}."),
        (4, lambda r: f"{N(r,2,30)} g of a non-volatile solute in {N(r,100,500,50)} g of water lowers the freezing point by {C(r,0.186,0.372,0.465,0.93)} C. Find the molar mass of the solute (Kf = 1.86)."),
        (5, lambda r: f"Find the solubility of {C(r,'AgCl','BaSO4','CaF2','Mg(OH)2','PbI2')} in {C(r,0.01,0.05,0.1)} M solution of a salt with a common ion, given Ksp = {N(r,1,9)}x10^-{N(r,8,12)}."),
        (2, lambda r: f"Find delta G at {N(r,250,1000,50)} K for a reaction with delta H = {N(r,-200,200,10)} kJ/mol and delta S = {N(r,-200,300,10)} J/mol K, and say whether it is spontaneous."),
    ],
    "Chemistry: Organic": [
        (2, lambda r: f"Write the IUPAC name of the compound {C(r,'CH3CH(CH3)CH2','CH3CH2CH(C2H5)','(CH3)3C','CH3CH=CH','CH3C(CH3)2CH2')}{C(r,'OH','CHO','COOH','Cl','NH2','CN')} and identify its functional group."),
        (3, lambda r: f"Predict the major product when {C(r,'propene','but-1-ene','2-methylpropene','styrene','cyclohexene')} reacts with {C(r,'HBr','HBr in peroxide','dilute H2SO4','Br2 in CCl4','B2H6 then H2O2/OH-')}, and name the rule followed."),
        (3, lambda r: f"Arrange in order of {C(r,'acidic strength','basic strength','reactivity towards SN1','reactivity towards SN2')}: {', '.join(r.sample(['phenol','ethanol','acetic acid','water','p-nitrophenol','aniline','methylamine','benzyl chloride','tert-butyl chloride','methyl bromide'], 4))}."),
        (4, lambda r: f"{C(r,'Benzene','Toluene','Nitrobenzene','Anisole','Chlorobenzene')} is treated with {C(r,'conc. HNO3/H2SO4','Br2/FeBr3','CH3COCl/AlCl3','CH3Cl/AlCl3')}. Give the major product and explain the directing effect."),
        (4, lambda r: f"Identify the product of {C(r,'aldol condensation','Cannizzaro reaction','Hofmann bromamide reaction','Wolff-Kishner reduction','Clemmensen reduction','Reimer-Tiemann reaction')} on {C(r,'acetaldehyde','benzaldehyde','acetone','propanamide','phenol','acetophenone')}, if it occurs, with reason."),
        (5, lambda r: f"A compound C{N(r,3,8)}H{N(r,6,16,2)}O decolourises bromine water and gives a positive {C(r,'iodoform','Tollens','Fehling','Lucas')} test. Deduce a possible structure and show the reactions."),
        (1, lambda r: f"How many {C(r,'sigma','pi')} bonds are there in a molecule of {C(r,'ethene','ethyne','benzene','acetone','acrylonitrile','buta-1,3-diene')}?"),
        (2, lambda r: f"How many structural isomers are possible for {C(r,'C4H10','C5H12','C4H9Cl','C3H8O','C4H10O','C3H6Cl2')}? Draw any two."),
    ],
    "Chemistry: Inorganic": [
        (2, lambda r: f"Write the electronic configuration of {C(r,'Fe','Cr','Cu','Mn','Co','Zn')}{C(r,'',' 2+',' 3+')} and find its number of unpaired electrons."),
        (3, lambda r: f"Using VSEPR theory, find the shape and bond angle of {C(r,'XeF2','XeF4','SF4','ClF3','PCl5','NH3','H2O','SF6','BrF5','IF7')}."),
        (3, lambda r: f"Find the spin-only magnetic moment of [{C(r,'Fe','Co','Ni','Mn','Cr')}({C(r,'CN','NH3','H2O','Cl')})6] with the metal in the +{N(r,2,3)} state, and say whether it is inner or outer orbital."),
        (1, lambda r: f"Arrange in increasing order of {C(r,'atomic radius','ionisation energy','electronegativity','electron gain enthalpy')}: {', '.join(r.sample(['Li','Na','K','F','Cl','Br','O','N','C','Mg','Al','Si'], 4))}."),
        (4, lambda r: f"Balance the redox equation in {C(r,'acidic','basic')} medium: {C(r,'MnO4- + Fe2+','Cr2O7 2- + I-','MnO4- + C2O4 2-','Cr2O7 2- + SO2','MnO4- + H2O2')} and find the n-factor of the oxidant."),
        (4, lambda r: f"Explain why {C(r,'NF3 is not a Lewis base like NH3','BF3 is a weaker Lewis acid than BCl3','PbCl4 is less stable than SnCl4','Tl+ is more stable than Tl3+','H2S is more acidic than H2O','SiCl4 hydrolyses but CCl4 does not')} with reference to {C(r,'back bonding','inert pair effect','bond strength','vacant d orbitals','electronegativity')}."),
        (5, lambda r: f"How many geometrical and optical isomers exist for [M({C(r,'en','ox')})2{C(r,'Cl2','(NH3)2','Br Cl','(H2O)Cl')}]{C(r,'','+','-')}? Draw them."),
        (2, lambda r: f"Name the ore of {C(r,'aluminium','iron','copper','zinc','lead','silver')} and the method used to concentrate it, with one equation from its extraction at about {N(r,500,1500,100)} C."),
    ],
    "Mathematics: Algebra": [
        (2, lambda r: f"Find the sum of the first {N(r,10,40)} terms of the arithmetic progression {(a := N(r,1,20))}, {a + (d := N(r,2,9))}, {a + 2 * d}, ..."),
        (3, lambda r: f"If the roots of x^2 - {N(r,3,15)}x + {N(r,2,30)} = 0 are a and b, find the value of a^{N(r,2,4)} + b^{N(r,2,4)}."),
        (3, lambda r: f"Find the coefficient of x^{N(r,2,8)} in the expansion of ({N(r,1,4)} + {N(r,1,5)}x)^{N(r,8,15)}."),
        (4, lambda r: f"In how many ways can {N(r,5,9)} boys and {N(r,3,6)} girls sit in a row so that no two girls sit together?"),
        (4, lambda r: f"Find the number of complex numbers z with |z| = 1 that satisfy z^{N(r,3,12)} = {C(r,'z','conj(z)','1','-1','i')}."),
        (5, lambda r: f"A bag holds {N(r,2,8)} red, {N(r,2,8)} blue and {N(r,1,6)} green balls. {N(r,2,4)} are drawn at random without replacement. Find the probability that all of them are of different colours or all of the same colour."),
        (1, lambda r: f"Find the {N(r,5,20)}th term of the geometric progression {N(r,1,5)}, {N(r,6,15)}, ... if its common ratio is {C(r,2,3,'1/2','-2')}."),
        (2, lambda r: (lambda n: f"If A is a {n}x{n} matrix with |A| = {N(r,2,9)}, find |{N(r,2,4)}A| and |adj A|.")(N(r,2,4))),
    ],
    "Mathematics: Calculus": [
        (2, lambda r: f"Find dy/dx if y = {C(r,'sin','cos','tan','e^','log')}({N(r,2,9)}x^{N(r,2,5)} + {N(r,1,9)})."),
        (3, lambda r: f"Evaluate the limit as x tends to 0 of ({C(r,'sin','tan','arcsin','arctan')}({N(r,2,9)}x) - {N(r,1,5)}x) / ({N(r,1,4)}x^{N(r,1,3)})."),
        (3, lambda r: f"Evaluate the integral of x^{N(r,1,4)} e^({N(r,1,5)}x) dx from 0 to {N(r,1,3)}."),
        (4, lambda r: f"Find the area bounded by y = x^{N(r,2,3)} and y = {N(r,1,6)}x{C(r,'',' + ' + str(N(r,1,4)))}."),
        (4, lambda r: f"Solve the differential equation dy/dx + {N(r,1,6)}y/x = x^{N(r,1,4)}, given y({N(r,1,3)}) = {N(r,0,5)}."),
        (5, lambda r: f"Find the maximum volume of a {C(r,'right circular cylinder','right circular cone','rectangular box with square base')} inscribed in a sphere of radius {N(r,3,15)} cm."),
        (1, lambda r: f"Find the slope of the tangent to y = {N(r,1,6)}x^3 - {N(r,1,9)}x + {N(r,1,9)} at x = {N(r,-3,4)}."),
        (2, lambda r: f"Find the intervals where f(x) = x^3 - {N(r,3,15,3)}x^2 + {N(r,9,48,3)}x + {N(r,1,9)} is increasing."),
    ],
    "Mathematics: Coordinate Geometry and Vectors": [
        (2, lambda r: f"Find the equation of the line through ({N(r,-5,5)}, {N(r,-5,5)}) perpendicular to {N(r,1,6)}x + {N(r,1,6)}y = {N(r,1,20)}."),
        (3, lambda r: f"Find the centre and radius of the circle x^2 + y^2 {C(r,'-','+')} {N(r,2,12,2)}x {C(r,'-','+')} {N(r,2,12,2)}y - {N(r,1,40)} = 0, and the length of the tangent from the origin."),
        (3, lambda r: (lambda k: f"Find the eccentricity and the foci of the {k} x^2/{N(r,25,64)} {'+' if k == 'ellipse' else '-'} y^2/{N(r,1,24)} = 1.")(C(r,'ellipse','hyperbola'))),
        (4, lambda r: f"Find the equation of the normal to the parabola y^2 = {N(r,4,24,4)}x at the point with parameter t = {N(r,1,4)}, and where it meets the curve again."),
        (4, lambda r: f"Find the shortest distance between the lines r = ({N(r,0,5)}i + {N(r,0,5)}j + {N(r,0,5)}k) + s({N(r,1,4)}i - {N(r,1,4)}j + k) and r = ({N(r,0,5)}i - {N(r,0,5)}j + {N(r,1,5)}k) + t({N(r,1,4)}i + j - {N(r,1,4)}k)."),
        (5, lambda r: f"A variable line through ({N(r,1,6)}, {N(r,1,6)}) meets the axes at A and B. Find the locus of the {C(r,'midpoint of AB','centroid of triangle OAB','foot of the perpendicular from O to AB')}."),
        (1, lambda r: f"Find the distance between the points ({N(r,-9,9)}, {N(r,-9,9)}, {N(r,-9,9)}) and ({N(r,-9,9)}, {N(r,-9,9)}, {N(r,-9,9)})."),
        (2, lambda r: f"Find the angle between the vectors {N(r,1,5)}i + {N(r,-3,3)}j + {N(r,1,4)}k and {N(r,-3,3)}i + {N(r,1,5)}j - {N(r,1,4)}k."),
    ],
}

def make_rows(seed=None):
    """[(topic, setter, difficulty, text)] x 3000: 300 per topic, 75 per setter, unique texts."""
    r = random.Random(seed)
    setters = [f"Setter {s + 1:02d}" for s in range(40) for _ in range(75)]; r.shuffle(setters)
    rows, seen = [], set()
    for topic, tpls in TOPICS.items():
        made = 0
        while made < 300:
            base, f = r.choice(tpls); text = f(r)
            if text.casefold() in seen: continue
            seen.add(text.casefold())
            diff = min(5, max(1, base + r.choice((-1, 0, 0, 0, 1))))
            rows.append((topic, setters[len(rows)], diff, text)); made += 1
    return rows

def make_csv(seed=None):
    out = io.StringIO(); w = csv.writer(out, lineterminator="\n"); w.writerow(["topic", "setter", "difficulty", "text"])
    w.writerows(make_rows(seed)); return out.getvalue()

if __name__ == "__main__":  # self-check: the bank passes the same rules as an uploaded one
    import os, tempfile
    from ghost import load_bank
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as f: f.write(make_csv(1))
    try: bank = load_bank(f.name)
    finally: os.unlink(f.name)
    assert len(bank) == 3000 and len({q["text"] for q in bank}) == 3000
    print("ok", len(make_csv(1)), "bytes;", bank[0]["text"])
