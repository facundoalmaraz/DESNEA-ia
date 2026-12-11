# Imagen de PRUEBA para el experimento de seguridad.
# Tiene problemas a proposito para que Trivy tenga algo que encontrar:
#   - base vieja (node:16 ya no recibe actualizaciones)
#   - corre como root (no hay instruccion USER)
#   - copia todo el repo, incluido .env.test (con un secreto falso)
FROM node:16-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
CMD ["node", "-e", "console.log('exp-sca')"]
