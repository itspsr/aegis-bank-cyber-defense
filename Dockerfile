# AEGIS – static site served by nginx. Optional run method; see README.
FROM nginx:alpine
COPY . /usr/share/nginx/html
EXPOSE 80
