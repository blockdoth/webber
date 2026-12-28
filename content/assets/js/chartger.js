const colors = ["#d04131", "#9c9e27", "#cf9f2d", "#6f8b81", "#708b81"];

function showTooltip(event, content) {
    tooltip.textContent = content;
    tooltip.style.display = "block";
    moveTooltip(event);
}

function moveTooltip(event) {
    tooltip.style.left = `${event.clientX + 12}px`;
    tooltip.style.top = `${event.clientY + 12}px`;
}

function hideTooltip() {
    tooltip.style.display = "none";
}

async function getMetrics() {
  const url = "http://127.0.0.1:4000/api/metrics?format=json";
  try {
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Response status: ${response.status}`);
    }

    const result = await response.json();
    return result
  } catch (error) {
    console.error(error.message);
  }
}

function pieSlice(cx, cy, r, start, end) {
    const point = angle => {
        const rad = (angle - 90) * Math.PI / 180;
        return [
            cx + r * Math.cos(rad),
            cy + r * Math.sin(rad)
        ];
    };

    const [x1, y1] = point(start);
    const [x2, y2] = point(end);
    const largeArc = end - start > 180 ? 1 : 0;

    return `M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${largeArc} 1 ${x2} ${y2} Z`;
}


function pieChart(values, id) {
  const ns = "http://www.w3.org/2000/svg";
  const total = values.reduce((a, b) => a + b, 0);
  const chart = document.getElementById(id);

  let angle = 0;

  values.forEach((value, i) => {
      const next = angle + value / total * 360;

      const path = document.createElementNS(
          ns, "path"
      );
      path.classList.add("chart-pie");

      path.setAttribute("d", pieSlice(100, 100, 90, angle, next));
      path.setAttribute("fill", colors[i]);
      path.setAttribute("stroke", "#ffffff");
      path.setAttribute("stroke-width", "2");

      path.addEventListener("mouseenter", event => {
          showTooltip(event, `${value} (${(value / total * 100).toFixed(1)}%)`);
      });

      path.addEventListener("mousemove", moveTooltip);

      path.addEventListener("mouseleave", hideTooltip);

      chart.appendChild(path);
      angle = next;
  });
}


function barChart(values, labels, id) {
      const chart = document.getElementById(id);
      const ns = "http://www.w3.org/2000/svg";

      const width = 400;
      const height = 250;
      const padding = 30;
      const max = Math.max(...values);

      const barWidth = (width - 2 * padding) / values.length;

      values.forEach((value, i) => {
          const barHeight = (value / max) * (height - 2 * padding - 20);
          const x = padding + i * barWidth + 4;
          const y = height - padding - barHeight;

          const rect = document.createElementNS(ns, "rect");
          rect.setAttribute("x", x);
          rect.setAttribute("y", y);
          rect.setAttribute("width", barWidth - 8);
          rect.setAttribute("height", barHeight);
          rect.setAttribute("fill", colors[i % colors.length]);
          chart.appendChild(rect);

          const label = document.createElementNS(ns, "text");
          label.setAttribute("x", x + (barWidth - 8) / 2);
          label.setAttribute("y", height - 10);
          label.setAttribute("text-anchor", "middle");
          label.setAttribute("fill", "white");
          label.setAttribute("font-size", "11");
          label.textContent = labels[i];
          chart.appendChild(label);

      });
  }

  function histogramChart(hist, id, scale) {
        const chart = document.getElementById(id);
        const ns = "http://www.w3.org/2000/svg";

        const entries = Object.entries(hist.buckets).slice(0,-1)
            .sort(([a], [b]) => {
                if (a === "+Inf") return 1;
                if (b === "+Inf") return -1;
                return Number(a) - Number(b);
            });

        const labels = entries.map(([key]) => key * scale);
        const values = entries.map(([, value], i) =>
             Math.log(value - (i > 0 ? entries[i - 1][1] : 0))
        );

        const width = 400;
        const height = 250;
        const padding = 30;
        const max = Math.max(...values);

        const barWidth = (width - 2 * padding) / values.length;

        values.forEach((value, i) => {
            const barHeight = (value / max) * (height - 2 * padding - 20);
            const x = padding + i * barWidth + 4;
            const y = height - padding - barHeight;

            const rect = document.createElementNS(ns, "rect");
            rect.setAttribute("x", x);
            rect.setAttribute("y", y);
            rect.setAttribute("width", barWidth - 8);
            rect.setAttribute("height", barHeight);
            rect.setAttribute("fill", colors[i % colors.length]);
            chart.appendChild(rect);

            const label = document.createElementNS(ns, "text");
            label.setAttribute("x", x + (barWidth - 8) / 2);
            label.setAttribute("y", height - 10);
            label.setAttribute("text-anchor", "middle");
            label.setAttribute("fill", "white");
            label.setAttribute("font-size", "11");
            label.textContent = labels[i];
            chart.appendChild(label);

        });
    }

    function lineChart(datasets, labels, id) {
        const chart = document.getElementById(id);
        const ns = "http://www.w3.org/2000/svg";

        const width = 400;
        const height = 250;
        const padding = 35;

        const allValues = datasets.flatMap(d => d.values);
        const max = Math.max(...allValues);
        const min = Math.min(0, ...allValues);

        const plotWidth = width - 2 * padding;
        const plotHeight = height - 2 * padding;

        const x = i => padding + (i / (labels.length - 1)) * plotWidth;
        const y = value => height - padding - ((value - min) / (max - min || 1)) * plotHeight;

        datasets.forEach((dataset, index) => {
            const color = dataset.color || colors[index % colors.length];

            // Line
            const line = document.createElementNS(ns, "polyline");
            line.setAttribute("points", dataset.values.map((v, i) => `${x(i)},${y(v)}`).join(" "));
            line.setAttribute("fill", "none");
            line.setAttribute("stroke", color);
            line.setAttribute("stroke-width", "2");
            line.classList.add("chart-line");
            chart.appendChild(line);

            dataset.values.forEach((value, i) => {
                // Point
                const circle = document.createElementNS(ns, "circle");
                circle.setAttribute("cx", x(i));
                circle.setAttribute("cy", y(value));
                circle.setAttribute("r", "3");
                circle.setAttribute("fill", color);

                circle.addEventListener("mouseenter", event => {
                    showTooltip(event, `${dataset.label}: ${value} (${labels[i]})`);
                });

                circle.addEventListener("mousemove", moveTooltip);

                circle.addEventListener("mouseleave", hideTooltip);

                chart.appendChild(circle);
            });
        });

        // X-axis labels
        labels.forEach((value, i) => {
            const label = document.createElementNS(ns, "text");
            label.setAttribute("x", x(i));
            label.setAttribute("y", height - 10);
            label.setAttribute("text-anchor", "middle");
            label.setAttribute("fill", "white");
            label.setAttribute("font-size", "11");
            label.textContent = value;
            chart.appendChild(label);
        });
    }
